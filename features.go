package main

import (
	"fmt"
	"math"
	"sort"
	"strconv"
	"strings"
	"time"
)

// ---- features ---------------------------------------------------------------------

var secondLevels = map[string]bool{"co": true, "com": true, "net": true, "org": true, "gov": true, "ac": true,
	"edu": true, "or": true, "ne": true, "go": true, "mil": true, "nom": true, "ltd": true, "plc": true, "sch": true}

// baseDomain returns the registrable domain (eTLD+1, heuristic) and the
// subdomain part to its left.
func baseDomain(name string) (string, string) {
	l := strings.Split(name, ".")
	n := 2
	if len(l) >= 3 && len(l[len(l)-1]) == 2 && secondLevels[l[len(l)-2]] {
		n = 3
	}
	if strings.HasSuffix(name, ".in-addr.arpa") || strings.HasSuffix(name, ".ip6.arpa") {
		n = 2
	}
	if len(l) <= n {
		return name, ""
	}
	return strings.Join(l[len(l)-n:], "."), strings.Join(l[:len(l)-n], ".")
}

// benignEncoded are services whose legitimate queries look like tunnels
// (hash / IP lookups encoded in labels). Hits are reported as INFO only.
var benignEncoded = []string{"in-addr.arpa", "ip6.arpa", "spamhaus.org", "spamcop.net", "surbl.org", "uribl.com",
	"sorbs.net", "barracudacentral.org", "dnswl.org", "mailspike.net", "sophosxl.net", "mcafee.com", "trendmicro.com",
	"senderbase.org", "e5.sk", "cymru.com", "akamaiedge.net", "akamai.net", "cloudfront.net", "amazonaws.com",
	"googlevideo.com", "1e100.net", "gvt1.com", "msedge.net", "trafficmanager.net", "azureedge.net", "fastly.net",
	"edgekey.net", "apple-dns.net", "icloud.com", "local", "lan", "arpa"}

func isBenignEncoded(base string) bool {
	for _, b := range benignEncoded {
		if base == b || strings.HasSuffix(base, "."+b) {
			return true
		}
	}
	return false
}

// encKind classifies one label: "hex", "base32", "base64" or "".
func encKind(s string) string {
	if len(s) < 16 {
		return ""
	}
	hexOK, b32, b64 := true, true, true
	digits := 0
	for _, c := range s {
		lc := c | 0x20
		isHex := (c >= '0' && c <= '9') || (lc >= 'a' && lc <= 'f')
		if !isHex {
			hexOK = false
		}
		if c >= '0' && c <= '9' {
			digits++
		}
		if !((lc >= 'a' && lc <= 'z') || (c >= '0' && c <= '9')) {
			b32 = false
			if c != '-' && c != '_' {
				b64 = false
			}
		}
	}
	switch {
	case hexOK && digits > 0:
		return "hex"
	case b32 && digits > 0 && digits < len(s): // letters + digits, no dictionary-looking runs
		vowels := 0
		for _, c := range strings.ToLower(s) {
			if strings.ContainsRune("aeiou", c) {
				vowels++
			}
		}
		if float64(vowels)/float64(len(s)) < 0.30 {
			return "base32"
		}
	case b64 && digits > 0:
		return "base64"
	}
	return ""
}

func charEntropy(s string) float64 {
	if s == "" {
		return 0
	}
	var cnt [256]int
	for i := 0; i < len(s); i++ {
		cnt[s[i]]++
	}
	h := 0.0
	for _, c := range cnt {
		if c > 0 {
			p := float64(c) / float64(len(s))
			h -= p * math.Log2(p)
		}
	}
	return h
}

// Profile is the per (client, registered domain) behaviour summary.
type Profile struct {
	Src         string  `json:"src"`
	Domain      string  `json:"domain"`
	Queries     int     `json:"queries"`
	UniqueSubs  int     `json:"unique_subdomains"`
	AvgSubLen   float64 `json:"avg_subdomain_len"`
	MaxLabel    int     `json:"max_label_len"`
	Entropy     float64 `json:"subdomain_entropy"`
	EncodedFrac float64 `json:"encoded_fraction"`
	Encoding    string  `json:"encoding,omitempty"`
	TXTNull     int     `json:"txt_null_private"`
	NXDomain    int     `json:"nxdomain"`
	Answered    int     `json:"answered"`
	ExfilBytes  int     `json:"est_exfil_bytes"`
	BeaconCV    float64 `json:"beacon_cv,omitempty"`
	BeaconSec   float64 `json:"beacon_interval_s,omitempty"`
	Tool        string  `json:"tool_hint,omitempty"`
	Benign      bool    `json:"known_encoded_service,omitempty"`
	Score       float64 `json:"score"`
	Sample      string  `json:"sample"`
	First, Last time.Time
}

func profileTraffic(qs []DNSQuery) []Profile {
	type acc struct {
		qs   []DNSQuery
		subs map[string]bool
	}
	groups := map[string]*acc{}
	var order []string
	for _, q := range qs {
		base, _ := baseDomain(q.QName)
		k := q.Src + "|" + base
		if groups[k] == nil {
			groups[k] = &acc{subs: map[string]bool{}}
			order = append(order, k)
		}
		groups[k].qs = append(groups[k].qs, q)
	}
	var out []Profile
	for _, k := range order {
		g := groups[k]
		base, _ := baseDomain(g.qs[0].QName)
		p := Profile{Src: g.qs[0].Src, Domain: base, Queries: len(g.qs), Benign: isBenignEncoded(base)}
		var concat strings.Builder
		subLen, labels, encoded := 0, 0, 0
		kinds := map[string]int{}
		var times []time.Time
		for _, q := range g.qs {
			_, sub := baseDomain(q.QName)
			if q.QType == "TXT" || q.QType == "NULL" || q.QType == "PRIVATE" || strings.HasPrefix(q.QType, "TYPE") {
				p.TXTNull++
			}
			switch q.RCode {
			case "NXDOMAIN":
				p.NXDomain++
				p.Answered++
			case "":
			default:
				p.Answered++
			}
			if strings.Contains(q.QName, "dnscat") {
				p.Tool = "dnscat2"
			}
			if q.HasTime {
				times = append(times, q.Time)
			}
			if sub == "" || g.subs[sub] {
				continue
			}
			g.subs[sub] = true
			if p.Sample == "" || len(q.QName) > len(p.Sample) {
				p.Sample = q.QName
			}
			subLen += len(strings.ReplaceAll(sub, ".", ""))
			if concat.Len() < 1<<16 {
				concat.WriteString(strings.ToLower(strings.ReplaceAll(sub, ".", "")))
			}
			for _, lab := range strings.Split(sub, ".") {
				labels++
				if len(lab) > p.MaxLabel {
					p.MaxLabel = len(lab)
				}
				if e := encKind(lab); e != "" {
					encoded++
					kinds[e]++
				}
			}
		}
		p.UniqueSubs = len(g.subs)
		if p.UniqueSubs > 0 {
			p.AvgSubLen = float64(subLen) / float64(p.UniqueSubs)
		}
		if labels > 0 {
			p.EncodedFrac = float64(encoded) / float64(labels)
		}
		best := 0
		for e, n := range kinds {
			if n > best {
				p.Encoding, best = e, n
			}
		}
		p.Entropy = charEntropy(concat.String())
		ratio := map[string]float64{"hex": 0.5, "base32": 0.625, "base64": 0.75}[p.Encoding]
		if ratio == 0 {
			ratio = 0.6
		}
		p.ExfilBytes = int(float64(subLen) * ratio)
		if p.Tool == "" && p.TXTNull*2 > p.Queries && p.Queries >= 10 {
			for _, q := range g.qs {
				if q.QType == "NULL" || q.QType == "PRIVATE" {
					p.Tool = "iodine-like (NULL records)"
					break
				}
			}
		}
		// beaconing: regular inter-query intervals
		if len(times) >= 8 {
			sort.Slice(times, func(i, j int) bool { return times[i].Before(times[j]) })
			p.First, p.Last = times[0], times[len(times)-1]
			var d []float64
			for i := 1; i < len(times); i++ {
				d = append(d, times[i].Sub(times[i-1]).Seconds())
			}
			m := mean(d)
			if m >= 1 {
				p.BeaconSec, p.BeaconCV = m, stddev(d)/m
			}
		} else if len(times) > 0 {
			sort.Slice(times, func(i, j int) bool { return times[i].Before(times[j]) })
			p.First, p.Last = times[0], times[len(times)-1]
		}
		p.Score = tunnelScore(p)
		out = append(out, p)
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Score > out[j].Score })
	return out
}

// tunnelScore weighs the features (0..100). Cardinality and label shape carry
// most weight; small samples are damped so a handful of odd lookups cannot
// look like a tunnel.
func tunnelScore(p Profile) float64 {
	if p.Queries == 0 {
		return 0
	}
	s := 0.0
	if p.UniqueSubs >= 5 {
		s += math.Min(22, 5*math.Log2(float64(p.UniqueSubs)/4+1))
	}
	s += math.Min(18, math.Max(0, p.AvgSubLen-12)*0.9)
	s += math.Min(18, p.EncodedFrac*24)
	switch {
	case p.MaxLabel >= 52:
		s += 12
	case p.MaxLabel >= 40:
		s += 8
	case p.MaxLabel >= 30:
		s += 4
	}
	if p.Entropy >= 3.8 && p.AvgSubLen >= 16 {
		s += math.Min(8, (p.Entropy-3.8)*8)
	}
	s += math.Min(12, float64(p.TXTNull)/float64(p.Queries)*16)
	if p.Answered > 0 {
		s += math.Min(6, float64(p.NXDomain)/float64(p.Answered)*8)
	}
	if p.BeaconSec > 0 && p.BeaconCV < 0.3 {
		s += 6
	}
	if p.Tool != "" {
		s += 10
	}
	if p.Queries < 10 {
		s *= float64(p.Queries) / 10
	}
	return math.Round(clampF(s, 0, 100)*10) / 10
}

func humanBytesI(n int) string {
	switch {
	case n >= 1<<20:
		return fmt.Sprintf("%.1f MiB", float64(n)/(1<<20))
	case n >= 1<<10:
		return fmt.Sprintf("%.1f KiB", float64(n)/(1<<10))
	}
	return fmt.Sprintf("%d B", n)
}

func tunnelFindings(profiles []Profile, threshold float64) []Finding {
	var fs []Finding
	for _, p := range profiles {
		desc := fmt.Sprintf("%d queries to %s from %s: %d unique subdomains (avg %.0f chars, longest label %d), %.0f%% encoded-looking labels%s, entropy %.2f bits/char, %d TXT/NULL, %d NXDOMAIN. Estimated data carried in query names: %s.",
			p.Queries, p.Domain, p.Src, p.UniqueSubs, p.AvgSubLen, p.MaxLabel, p.EncodedFrac*100,
			map[bool]string{true: " (" + p.Encoding + ")", false: ""}[p.Encoding != ""], p.Entropy, p.TXTNull, p.NXDomain, humanBytesI(p.ExfilBytes))
		if p.Score >= threshold {
			sev := SevLow
			switch {
			case p.Score >= 70:
				sev = SevHigh
			case p.Score >= 45:
				sev = SevMedium
			}
			if sev == SevHigh && (p.ExfilBytes >= 1<<20 || p.Tool != "") {
				sev = SevCritical
			}
			title := "Possible DNS tunnel"
			if sev == SevHigh || sev == SevCritical {
				title = "DNS tunnel"
			}
			if p.Tool != "" {
				title += " — " + p.Tool
			}
			fix := "Isolate " + p.Src + " and inspect the process making these lookups; sinkhole/block " + p.Domain + " (RPZ) and alert on long, high-entropy query names."
			if p.Benign {
				sev, title = SevInfo, "Encoded lookups to a known reputation/CDN service"
				desc += " The domain is a known service that legitimately encodes data in names (DNSBL, AV cloud lookups, CDN, reverse DNS)."
				fix = "Expected traffic; allow-list if confirmed."
			}
			fs = append(fs, Finding{ID: "DT-TUNNEL", Title: fmt.Sprintf("%s: %s → %s", title, p.Src, p.Domain), Severity: sev,
				Score: p.Score, Category: "dns-tunnel", Subject: p.Src + " → " + p.Domain, Description: desc,
				Evidence: "e.g. " + truncStr(p.Sample, 120), ATTCK: []string{"T1071.004", "T1572", "T1048.003"},
				Remediation: fix, Reference: "SANS: Detecting DNS Tunneling; MITRE T1071.004"})
		}
		if p.BeaconSec > 0 && p.BeaconCV < 0.3 && !p.Benign && p.Queries >= 8 && p.UniqueSubs >= 3 {
			sev := SevMedium
			if p.Score >= 45 {
				sev = SevHigh
			}
			fs = append(fs, Finding{ID: "DT-BEACON", Title: fmt.Sprintf("Regular DNS beacon: %s → %s every %.1fs", p.Src, p.Domain, p.BeaconSec),
				Severity: sev, Score: sevWeight(sev), Category: "dns-tunnel", Subject: p.Src + " → " + p.Domain,
				Description: fmt.Sprintf("%d lookups at a mean interval of %.1fs with a coefficient of variation of %.2f — machine-timed check-ins typical of C2 over DNS.", p.Queries, p.BeaconSec, p.BeaconCV),
				Evidence:    fmt.Sprintf("%s … %s", p.First.Format(time.RFC3339), p.Last.Format(time.RFC3339)),
				ATTCK:       []string{"T1071.004", "T1029"}, Remediation: "Correlate with process/EDR telemetry on " + p.Src + "."})
		}
	}
	if len(fs) == 0 {
		fs = append(fs, Finding{ID: "DT-OK", Title: "No DNS tunneling indicators", Severity: SevInfo,
			Score: sevWeight(SevInfo), Category: "dns-tunnel", Description: "No client/domain pair scored above the threshold."})
	}
	return fs
}

func scoreBreakdown(p Profile) string {
	var b strings.Builder
	row := func(k, v string) { fmt.Fprintf(&b, "  %-26s %s\n", k, v) }
	row("unique subdomains", strconv.Itoa(p.UniqueSubs))
	row("avg subdomain length", fmt.Sprintf("%.1f chars", p.AvgSubLen))
	row("longest label", strconv.Itoa(p.MaxLabel))
	row("encoded-looking labels", fmt.Sprintf("%.0f%% %s", p.EncodedFrac*100, p.Encoding))
	row("character entropy", fmt.Sprintf("%.2f bits/char", p.Entropy))
	row("TXT/NULL/private queries", fmt.Sprintf("%d of %d", p.TXTNull, p.Queries))
	row("NXDOMAIN", fmt.Sprintf("%d of %d answered", p.NXDomain, p.Answered))
	if p.BeaconSec > 0 {
		row("timing", fmt.Sprintf("every %.1fs, CV %.2f", p.BeaconSec, p.BeaconCV))
	}
	row("est. bytes in names", humanBytesI(p.ExfilBytes))
	if p.Tool != "" {
		row("tool fingerprint", p.Tool)
	}
	row("SCORE", fmt.Sprintf("%.1f / 100", p.Score))
	return b.String()
}
