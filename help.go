package main

import (
	"fmt"
	"strings"
)

// ---------------------------------------------------------------------------
// Help & Usage  (interactive menu [H])
// Page 1: in-app guide (what the tool does, every menu option, tips).
// Page 2: the full command-line reference (same text as --help).
// ---------------------------------------------------------------------------

type owlHelpItem struct{ key, text string }

func owlHelpWrap(s string, width int) []string {
	var out []string
	for _, para := range strings.Split(s, "\n") {
		words := strings.Fields(para)
		if len(words) == 0 {
			out = append(out, "")
			continue
		}
		cur := ""
		for _, w := range words {
			if cur != "" && len([]rune(cur))+1+len([]rune(w)) > width {
				out = append(out, cur)
				cur = w
			} else if cur == "" {
				cur = w
			} else {
				cur += " " + w
			}
		}
		out = append(out, cur)
	}
	return out
}

func owlHelpTitle(t string) {
	fmt.Println()
	fmt.Println("  " + col("▸ "+t, B+CY))
}

func owlHelpPara(lines []string) {
	for _, l := range lines {
		for _, w := range owlHelpWrap(l, 60) {
			fmt.Println("    " + col(w, W))
		}
	}
}

func owlHelpRows(items []owlHelpItem) {
	kw := 0
	for _, it := range items {
		if n := len([]rune(it.key)); n > kw {
			kw = n
		}
	}
	for _, it := range items {
		k := "[" + it.key + "]" + strings.Repeat(" ", kw-len([]rune(it.key)))
		for i, w := range owlHelpWrap(it.text, 56-kw) {
			if i == 0 {
				fmt.Println("    " + col(k, YLW+B) + "  " + col(w, W))
			} else {
				fmt.Println("    " + strings.Repeat(" ", kw+2) + "  " + col(w, W))
			}
		}
	}
}

func owlHelpRule() { fmt.Println(col(strings.Repeat("─", 66), CY)) }

func tuiHelp() {
	clear()
	banner()
	owlHelpRule()
	fmt.Println("  " + col("⬡  Help & Usage — "+APPNAME, B+CY))
	owlHelpRule()
	owlHelpTitle("WHAT IT DOES")
	owlHelpPara(owlHelpAbout)
	owlHelpTitle("HOW TO USE THE MENU")
	owlHelpPara(owlHelpFlow)
	owlHelpTitle("MENU OPTIONS")
	owlHelpRows(owlHelpMenu)
	owlHelpTitle("TIPS")
	owlHelpRows(owlHelpTips)
	fmt.Println()
	owlHelpRule()
	fmt.Println("  " + col("Next page: command-line flags & copy-paste examples", DIM))
	pause()
	clear()
	owlHelpCLI()
	fmt.Println()
	fmt.Println("  " + col("Tip: the same reference is printed by  "+APPNAME+" --help", DIM))
	pause()
}

var owlHelpAbout = []string{
	"ODNSTunnel finds DNS tunnelling, data exfiltration over DNS and DNS-based C2 (tools such as iodine, dnscat2 and DNS beacons). It groups every query by client and registered domain (e.g. 10.0.0.5 → evil.com) and scores each pair from 0 to 100.",
	"The score uses the number of unique subdomains, label length, base32/base64/hex-looking labels, entropy, TXT/NULL record use, the NXDOMAIN rate and regular beacon timing. Pairs above the threshold are reported with a grade and MITRE ATT&CK mapping.",
	"It reads Zeek dns.log (TSV or JSON), dnsmasq, BIND and Unbound query logs, JSON lines, and pcap / pcapng captures. The format is detected automatically.",
}

var owlHelpFlow = []string{
	"Type the number of an option (1 or 01) and press Enter. Start with [01] and give it a log or capture, or try [02] to see a full example. Options [03], [04], [05] and [07] then work on that last analysis. [H] opens this help, [0] or q quits.",
}

var owlHelpMenu = []owlHelpItem{
	{"01", "Analyse a log or capture: enter the file path, then the minimum score to report (0-100, blank = 25). Lower it to see more borderline traffic. Shows the ranked suspicious client/domain pairs and findings."},
	{"02", "Run synthetic demo: a tunnel and a beacon hidden among normal traffic, so you can see what a detection looks like."},
	{"03", "Score breakdown: shows the ranked list, then enter a row number (1 = top) to see how much each feature contributed to that pair's score."},
	{"04", "Query volume timeline: queries per minute. Tunnels show steady high volume, beacons show regular spikes."},
	{"05", "Top domains & query types: which registered domains and record types (A, AAAA, TXT, NULL ...) had the most queries."},
	{"06", "Explain the scoring: what each feature measures and why it points to tunnelling."},
	{"07", "Compare two reports: what is new and what was resolved between two JSON reports."},
	{"09", "Export last report: choose txt, md, json, csv, sarif or html and an output file (blank = print to screen)."},
	{"08", "Self-test: parser, capture and detector checks."},
}

var owlHelpTips = []owlHelpItem{
	{"*", "CDNs, antivirus and anti-spam lookups (long random-looking names) can score high too. Check the domain before treating it as an incident."},
	{"*", "A capture taken on the resolver or the gateway sees all clients. A capture on a single host sees only that host."},
	{"*", "Use --format sarif to send the results to a SIEM or code-scanning dashboard."},
}

func owlHelpCLI() { usage() }
