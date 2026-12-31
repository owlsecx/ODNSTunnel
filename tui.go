package main

import (
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"
)

// ---- interactive TUI ------------------------------------------------------------------

func needLast() bool {
	if lastAnalysis == nil {
		warnMsg("analyse a file (or run the demo) first")
		pause()
		return false
	}
	return true
}

var tuiActions = []struct {
	name, desc string
	run        func()
}{
	{"Analyse a log or capture", "Zeek / dnsmasq / BIND / Unbound / pcap", func() {
		p := prompt("file")
		qs, f, w, err := loadInput(p)
		if err != nil || len(qs) == 0 {
			errMsg(fmt.Sprint("no DNS queries loaded ", err))
			for _, x := range w {
				warnMsg(x)
			}
			pause()
			return
		}
		thr := 25.0
		if v, err := strconv.ParseFloat(prompt("score threshold (blank = 25)"), 64); err == nil {
			thr = v
		}
		showAnalysis(analyzeQueries(p, f, qs, thr, w))
		pause()
	}},
	{"Run synthetic demo", "Tunnel + beacon among normal traffic", func() { runDemo(); pause() }},
	{"Score breakdown", "Feature-by-feature view of a profile", func() {
		if !needLast() {
			return
		}
		printProfiles(lastAnalysis.profiles, 15)
		n, _ := strconv.Atoi(prompt("row number (1 = top)"))
		if n < 1 || n > len(lastAnalysis.profiles) {
			n = 1
		}
		p := lastAnalysis.profiles[n-1]
		sectionHeader(p.Src + " → " + p.Domain)
		fmt.Print(scoreBreakdown(p))
		pause()
	}},
	{"Query volume timeline", "Queries per minute, last analysis", func() {
		if !needLast() {
			return
		}
		sectionHeader("Queries per minute")
		fmt.Print(volumeHistogram(lastAnalysis.qs, 60))
		pause()
	}},
	{"Top domains & query types", "Volume by registered domain / qtype", func() {
		if !needLast() {
			return
		}
		sectionHeader("Top registered domains")
		dom, qt := map[string]float64{}, map[string]float64{}
		for _, q := range lastAnalysis.qs {
			d, _ := baseDomain(q.QName)
			dom[d]++
			qt[q.QType]++
		}
		top := func(m map[string]float64, n int) ([]string, []float64) {
			type kv struct {
				k string
				v float64
			}
			var l []kv
			for k, v := range m {
				l = append(l, kv{k, v})
			}
			sort.Slice(l, func(i, j int) bool { return l[i].v > l[j].v || l[i].v == l[j].v && l[i].k < l[j].k })
			var ks []string
			var vs []float64
			for i, x := range l {
				if i >= n {
					break
				}
				ks, vs = append(ks, x.k), append(vs, x.v)
			}
			return ks, vs
		}
		ks, vs := top(dom, 12)
		fmt.Print(barChart(ks, vs, 40))
		fmt.Println()
		sectionHeader("Query types")
		ks, vs = top(qt, 10)
		fmt.Print(barChart(ks, vs, 40))
		pause()
	}},
	{"Explain the scoring", "What each feature contributes", func() {
		sectionHeader("Scoring model (per client → registered domain)")
		for _, s := range []string{
			"unique subdomains (log-scaled)           up to 22",
			"average subdomain length beyond 12 chars up to 18",
			"share of hex/base32/base64-looking labels up to 18",
			"longest label ≥30 / ≥40 / ≥52 chars      4 / 8 / 12",
			"character entropy (long names only)      up to 8",
			"TXT / NULL / private-type share          up to 12",
			"NXDOMAIN share of answered queries       up to 6",
			"regular beacon timing (CV < 0.3)         6",
			"tool fingerprint (dnscat2, iodine-like)  10",
			"fewer than 10 queries → score scaled down proportionally",
			"≥70 tunnel (CRITICAL with a tool hint or ≥1 MiB carried) · ≥45 MEDIUM · ≥25 LOW",
			"known encoded services (DNSBL, AV cloud, CDNs, reverse DNS) → INFO",
		} {
			bulletLine(s)
		}
		pause()
	}},
	{"Compare two reports", "New and resolved findings of two JSON reports", uiCompare},
	{"Export last report", "txt / md / json / csv / sarif / html", func() {
		if !needLast() {
			return
		}
		f, err := chooseFormat(prompt("format txt/md/json/csv/sarif/html"), "")
		if err == nil {
			out := prompt("output file (blank = screen)")
			if err = writeOutput(out, renderReport(f, lastAnalysis.report())); err == nil && out != "" {
				okMsg("wrote " + out)
			}
		}
		if err != nil {
			errMsg(err.Error())
		}
		pause()
	}},
	{"Self-test", "Parser, capture and detector checks", func() { runSelfTest(); pause() }},
}

func bulletLine(s string) { fmt.Println("   " + col("•", CY) + " " + col(s, W)) }

func interactive() {
	for {
		items := make([]menuItem, len(tuiActions))
		for i, a := range tuiActions {
			items[i] = menuItem{key: fmt.Sprintf("%02d", i+1), name: a.name, desc: a.desc, clr: CY + B}
		}
		choice := strings.TrimSpace(menu(TAGLINE, items))
		if choice == "0" || choice == "00" || strings.EqualFold(choice, "q") || strings.EqualFold(choice, "exit") {
			clear()
			banner()
			okMsg("Session closed.")
			return
		}
		if strings.EqualFold(choice, "h") || strings.EqualFold(choice, "help") || choice == "?" {
			tuiHelp()
			continue
		}
		n, err := strconv.Atoi(choice)
		if err != nil || n < 1 || n > len(tuiActions) {
			if choice != "" {
				warnMsg("unknown selection")
				pause()
			}
			continue
		}
		clear()
		banner()
		tuiActions[n-1].run()
	}
}

func volumeHistogram(qs []DNSQuery, bucketSec int) string {
	counts := map[int64]float64{}
	var keys []int64
	for _, q := range qs {
		if !q.HasTime {
			continue
		}
		k := q.Time.Unix() / int64(bucketSec)
		if _, ok := counts[k]; !ok {
			keys = append(keys, k)
		}
		counts[k]++
	}
	if len(keys) == 0 {
		return "  (no timestamps in this input)\n"
	}
	sort.Slice(keys, func(i, j int) bool { return keys[i] < keys[j] })
	if len(keys) > 30 {
		keys = keys[len(keys)-30:]
	}
	labs, vals := make([]string, len(keys)), make([]float64, len(keys))
	for i, k := range keys {
		labs[i], vals[i] = time.Unix(k*int64(bucketSec), 0).UTC().Format("15:04"), counts[k]
	}
	return barChart(labs, vals, 40)
}
