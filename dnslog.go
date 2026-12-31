package main

import (
	"encoding/json"
	"fmt"
	"math"
	"net"
	"strconv"
	"strings"
	"time"
)

// ============================================================================
// ODNSTunnel DOMAIN ENGINE — DNS Tunnel Detector
// Ingests DNS query logs (generic, Zeek TSV/JSON, dnsmasq, BIND, Unbound) and
// packet captures (pcap/pcapng; Ethernet/VLAN, raw IP, Linux SLL/SLL2, NULL;
// IPv4/IPv6; UDP and TCP port 53), pairs responses with their queries, then
// profiles every (client, registered domain) pair: subdomain cardinality and
// length, encoded-label share, character entropy, TXT/NULL use, NXDOMAIN rate,
// estimated exfiltration volume and beacon regularity.
// ============================================================================

type DNSQuery struct {
	Time    time.Time
	HasTime bool
	Src     string
	QName   string
	QType   string
	RCode   string // NOERROR, NXDOMAIN, … ("" = unknown)
	Size    int
}

// ---- log parsing -------------------------------------------------------------

var syslogYear = time.Now().Year()

// parseTS accepts epoch seconds (with fraction), RFC3339, "YYYY-MM-DD HH:MM:SS",
// BIND "02-Jan-2006 15:04:05.000" and syslog "Jan _2 15:04:05" (consumes 1–3 fields).
func parseTS(f []string) (time.Time, int) {
	if len(f) == 0 {
		return time.Time{}, 0
	}
	s := strings.Trim(f[0], "[]")
	if v, err := strconv.ParseFloat(s, 64); err == nil && v > 1e8 && v < 1e11 {
		sec, frac := math.Modf(v)
		return time.Unix(int64(sec), int64(frac*1e9)), 1
	}
	for _, l := range []string{time.RFC3339Nano, "2006-01-02T15:04:05", "02-Jan-2006"} {
		if t, err := time.Parse(l, s); err == nil {
			if l == "02-Jan-2006" && len(f) > 1 {
				if t2, err := time.Parse("02-Jan-2006 15:04:05.000", s+" "+f[1]); err == nil {
					return t2, 2
				}
				if t2, err := time.Parse("02-Jan-2006 15:04:05", s+" "+f[1]); err == nil {
					return t2, 2
				}
			}
			return t, 1
		}
	}
	if len(f) > 1 {
		if t, err := time.Parse("2006-01-02 15:04:05", s+" "+strings.Split(f[1], ".")[0]); err == nil {
			return t, 2
		}
	}
	if len(f) > 2 {
		if t, err := time.Parse("Jan _2 15:04:05 2006", fmt.Sprintf("%s %2s %s %d", s, f[1], f[2], syslogYear)); err == nil {
			return t, 3
		}
	}
	return time.Time{}, 0
}

func normName(n string) string { return strings.ToLower(strings.TrimSuffix(strings.TrimSpace(n), ".")) }

func looksLikeType(s string) bool {
	s = strings.ToUpper(s)
	if dnsTypeNums[s] != 0 || strings.HasPrefix(s, "TYPE") {
		return true
	}
	return false
}

// parseDNSLog auto-detects the log format line by line.
func parseDNSLog(text string) ([]DNSQuery, string, []string) {
	var out []DNSQuery
	var warns []string
	format := "generic"
	var zeekCols map[string]int
	pending := map[string]int{} // dnsmasq: name → index of last query, for reply rcodes
	bad := 0
	for ln, line := range strings.Split(text, "\n") {
		line = strings.TrimRight(line, "\r")
		t := strings.TrimSpace(line)
		if t == "" {
			continue
		}
		if strings.HasPrefix(t, "#fields") {
			format, zeekCols = "zeek-tsv", map[string]int{}
			for i, c := range strings.Split(t, "\t")[1:] {
				zeekCols[c] = i
			}
			continue
		}
		if strings.HasPrefix(t, "#") || strings.HasPrefix(t, ";") {
			continue
		}
		var q DNSQuery
		ok := false
		switch {
		case zeekCols != nil:
			c := strings.Split(line, "\t")
			get := func(k string) string {
				if i, has := zeekCols[k]; has && i < len(c) && c[i] != "-" && c[i] != "(empty)" {
					return c[i]
				}
				return ""
			}
			if qn := get("query"); qn != "" {
				q = DNSQuery{Src: get("id.orig_h"), QName: normName(qn), QType: strings.ToUpper(get("qtype_name")), RCode: strings.ToUpper(get("rcode_name"))}
				q.Time, _ = parseTS([]string{get("ts")})
				ok = true
			}
		case strings.HasPrefix(t, "{"):
			format = "json"
			var m map[string]interface{}
			if json.Unmarshal([]byte(t), &m) == nil {
				str := func(keys ...string) string {
					for _, k := range keys {
						if v, has := m[k]; has {
							switch x := v.(type) {
							case string:
								return x
							case float64:
								return strconv.FormatFloat(x, 'f', -1, 64)
							}
						}
					}
					return ""
				}
				if qn := str("query", "qname", "question", "domain", "name"); qn != "" {
					q = DNSQuery{Src: str("id.orig_h", "src_ip", "client", "client_ip", "src"), QName: normName(qn),
						QType: strings.ToUpper(str("qtype_name", "qtype", "query_type", "type")), RCode: strings.ToUpper(str("rcode_name", "rcode", "response_code"))}
					q.Time, _ = parseTS([]string{str("ts", "timestamp", "time")})
					ok = true
				}
			}
		case strings.Contains(t, "dnsmasq") && (strings.Contains(t, " query[") || strings.Contains(t, " reply ") || strings.Contains(t, " cached ")):
			format = "dnsmasq"
			f := strings.Fields(t)
			ts, _ := parseTS(f)
			for i, tok := range f {
				if strings.HasPrefix(tok, "query[") && i+3 < len(f) && f[i+2] == "from" {
					q = DNSQuery{Time: ts, Src: f[i+3], QName: normName(f[i+1]), QType: strings.TrimSuffix(strings.TrimPrefix(tok, "query["), "]")}
					ok = true
				}
				if (tok == "reply" || tok == "cached") && i+3 < len(f) && f[i+2] == "is" {
					if idx, has := pending[normName(f[i+1])]; has {
						switch f[i+3] {
						case "NXDOMAIN":
							out[idx].RCode = "NXDOMAIN"
						case "SERVFAIL", "REFUSED":
							out[idx].RCode = f[i+3]
						default:
							if out[idx].RCode == "" {
								out[idx].RCode = "NOERROR"
							}
						}
					}
				}
			}
		case strings.Contains(t, "query: "):
			format = "bind"
			f := strings.Fields(t)
			ts, _ := parseTS(f)
			i := strings.Index(t, "query: ")
			rest := strings.Fields(t[i+7:])
			if len(rest) >= 3 {
				q = DNSQuery{Time: ts, QName: normName(rest[0]), QType: strings.ToUpper(rest[2])}
				for _, tok := range strings.Fields(t[:i]) {
					if h := strings.SplitN(tok, "#", 2); len(h) == 2 && net.ParseIP(h[0]) != nil {
						q.Src = h[0]
					}
				}
				ok = true
			}
		case strings.Contains(t, "unbound[") && strings.Contains(t, " info: "):
			format = "unbound"
			f := strings.Fields(t)
			ts, _ := parseTS(f)
			i := strings.Index(t, " info: ")
			rest := strings.Fields(t[i+7:])
			if len(rest) >= 3 && net.ParseIP(rest[0]) != nil && looksLikeType(rest[2]) {
				q = DNSQuery{Time: ts, Src: rest[0], QName: normName(rest[1]), QType: strings.ToUpper(rest[2])}
				ok = true
			}
		default:
			// generic: [TIMESTAMP] SRC QNAME QTYPE [RCODE] [SIZE]
			f := strings.Fields(t)
			ts, used := parseTS(f)
			f = f[used:]
			if len(f) >= 3 && looksLikeType(f[2]) {
				q = DNSQuery{Time: ts, Src: f[0], QName: normName(f[1]), QType: strings.ToUpper(f[2])}
				if len(f) >= 4 {
					q.RCode = strings.ToUpper(f[3])
				}
				if len(f) >= 5 {
					q.Size, _ = strconv.Atoi(f[4])
				}
				ok = true
			}
		}
		if !ok {
			if format == "generic" || format == "bind" {
				bad++
				if bad <= 5 {
					warns = append(warns, fmt.Sprintf("line %d: unrecognised: %s", ln+1, truncStr(t, 70)))
				}
			}
			continue
		}
		if q.QName == "" {
			continue
		}
		if q.Src == "" {
			q.Src = "unknown"
		}
		if q.QType == "" {
			q.QType = "A"
		}
		q.HasTime = !q.Time.IsZero()
		out = append(out, q)
		pending[q.QName] = len(out) - 1
	}
	if bad > 5 {
		warns = append(warns, fmt.Sprintf("… %d unrecognised lines in total", bad))
	}
	return out, format, warns
}
