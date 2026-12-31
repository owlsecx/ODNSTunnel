package main

import (
	"crypto/md5"
	"encoding/base32"
	"fmt"
	"math/rand"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"
)

// ---- demo data ------------------------------------------------------------------------

func demoDNSQueries() []DNSQuery {
	var qs []DNSQuery
	base := time.Date(2026, 10, 30, 9, 0, 0, 0, time.UTC)
	add := func(t time.Duration, src, name, typ, rc string) {
		qs = append(qs, DNSQuery{Time: base.Add(t), HasTime: true, Src: src, QName: name, QType: typ, RCode: rc})
	}
	r := rand.New(rand.NewSource(7))
	normal := []string{"www.example.com", "mail.example.com", "cdn.example.com", "api.github.com", "github.com",
		"www.google.com", "fonts.gstatic.com", "outlook.office365.com", "login.microsoftonline.com", "www.bbc.co.uk"}
	for i := 0; i < 120; i++ {
		add(time.Duration(r.Intn(3600))*time.Second, fmt.Sprintf("10.0.0.%d", 10+r.Intn(5)), normal[r.Intn(len(normal))], []string{"A", "AAAA", "HTTPS"}[r.Intn(3)], "NOERROR")
	}
	// CDN + DNSBL lookups that look encoded but are legitimate
	for i := 0; i < 30; i++ {
		add(time.Duration(r.Intn(3600))*time.Second, "10.0.0.12", fmt.Sprintf("rr%d---sn-%x.googlevideo.com", r.Intn(9), r.Int63()), "A", "NOERROR")
		add(time.Duration(r.Intn(3600))*time.Second, "10.0.0.25", fmt.Sprintf("%d.%d.%d.%d.zen.spamhaus.org", r.Intn(255), r.Intn(255), r.Intn(255), r.Intn(255)), "A", "NXDOMAIN")
	}
	// iodine-style: base32 payload in NULL queries, bursty
	for i := 0; i < 160; i++ {
		enc := strings.ToLower(strings.TrimRight(base32.StdEncoding.EncodeToString([]byte(fmt.Sprintf("seq%04d|/etc/shadow chunk %d %x", i, i, r.Int63()))), "="))
		add(time.Duration(600+i)*time.Second, "10.0.0.66", enc[:50]+"."+enc[50:]+".t.tunnel-lab.net", "NULL", "NOERROR")
	}
	// dnscat2-style: hex TXT queries every 5 s
	for i := 0; i < 40; i++ {
		lab := fmt.Sprintf("%x", md5.Sum([]byte(fmt.Sprintf("chunk-%d", i))))
		add(time.Duration(1200+i*5)*time.Second, "10.0.0.77", "dnscat."+lab+lab[:10]+".c2-lab.org", "TXT", "NOERROR")
	}
	sort.Slice(qs, func(i, j int) bool { return qs[i].Time.Before(qs[j].Time) })
	return qs
}

// ============================================================================
// Report glue, CLI, demo, self-test, TUI
// ============================================================================

type analysis struct {
	target   string
	format   string
	qs       []DNSQuery
	profiles []Profile
	fs       []Finding
	warns    []string
}

func analyzeQueries(target, format string, qs []DNSQuery, threshold float64, warns []string) *analysis {
	prof := profileTraffic(qs)
	return &analysis{target: target, format: format, qs: qs, profiles: prof, fs: tunnelFindings(prof, threshold), warns: warns}
}

func (a *analysis) report() Report {
	r := buildReport(a.target, append([]Finding{}, a.fs...))
	srcs, doms := map[string]bool{}, map[string]bool{}
	var first, last time.Time
	for _, q := range a.qs {
		srcs[q.Src] = true
		d, _ := baseDomain(q.QName)
		doms[d] = true
		if q.HasTime {
			if first.IsZero() || q.Time.Before(first) {
				first = q.Time
			}
			if q.Time.After(last) {
				last = q.Time
			}
		}
	}
	r.Stats = map[string]string{"input_format": a.format, "queries": strconv.Itoa(len(a.qs)),
		"clients": strconv.Itoa(len(srcs)), "registered_domains": strconv.Itoa(len(doms))}
	if !first.IsZero() {
		r.Stats["time_span"] = last.Sub(first).Round(time.Second).String()
	}
	for i, p := range a.profiles {
		if i >= 25 || p.Score < 10 {
			break
		}
		r.Profiles = append(r.Profiles, p)
	}
	r.Warnings = a.warns
	return r
}

var lastAnalysis *analysis

func loadInput(path string) ([]DNSQuery, string, []string, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, "", nil, err
	}
	if pk, err := readCapture(b); err == nil {
		qs, tcp := extractDNSFromCapture(pk)
		var w []string
		if len(qs) == 0 {
			w = append(w, "capture contains no DNS (port 53) traffic")
		}
		if tcp > 0 {
			w = append(w, fmt.Sprintf("%d DNS-over-TCP messages decoded (messages split across segments are skipped)", tcp))
		}
		return qs, "pcap", w, nil
	}
	qs, f, w := parseDNSLog(string(b))
	return qs, f, w, nil
}
