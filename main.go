// ============================================================================
// ODNSTunnel — DNS Tunnel Detector
// Author  : khaled.s.haddad
// Website : owlsec.org
// Language: Go (stdlib only, CGO disabled, static build)
// Category: ONet
// ============================================================================
package main

import (
	"flag"
	"fmt"
	"os"
	"strconv"
	"strings"
)

const APPNAME = "ODNSTunnel"

const SUITE = "Owl DNS Tunnel Suite"

const TAGLINE = "DNS Tunnel Detector"

const SUBLINE = "Logs · PCAP · Entropy · Encoded Labels · Exfil Volume · Beacons · Grade"

const VERSION = "2.0.0"

const AUTHOR = "khaled.s.haddad"

const WEBSITE = "owlsec.org"

var (
	fLog      = flag.String("log", "", "DNS query log file (alias: --input)")
	fInput    = flag.String("input", "", "DNS log or pcap/pcapng file (auto-detected)")
	fPcap     = flag.String("pcap", "", "pcap/pcapng file")
	fThresh   = flag.Float64("threshold", 25, "minimum tunnel score to report")
	fFormat   = flag.String("format", "", "report format: txt|md|json|csv|sarif")
	fOutput   = flag.String("output", "", "write to FILE")
	fBaseline = flag.String("baseline", "", "compare with an earlier JSON report")
	fCompare  = flag.String("compare", "", "OLD.json,NEW.json: compare two reports")
	fNoColor  = flag.Bool("no-color", false, "disable ANSI colour")
	fDemo     = flag.Bool("demo", false, "run demonstration")
	fSelfTest = flag.Bool("selftest", false, "run self-tests")
	fVersion  = flag.Bool("version", false, "print version")
)

func usage() {
	banner()
	sec := func(t string) { fmt.Println("  " + col(t, CY+B)) }
	sec("USAGE")
	fmt.Println("    ODNSTunnel [flags]          (no flags → interactive TUI)")
	fmt.Println()
	sec("DESCRIPTION")
	fmt.Println("    Detects DNS tunnelling / exfiltration / C2 in query logs and captures. Every")
	fmt.Println("    (client, registered domain) pair is scored on subdomain cardinality and length,")
	fmt.Println("    encoded-label share, entropy, TXT/NULL use, NXDOMAIN rate and beacon timing.")
	fmt.Println()
	sec("INPUT  (format auto-detected)")
	fmt.Println("    --input FILE      log or pcap/pcapng (--log / --pcap also accepted)")
	fmt.Println("                      logs: Zeek dns.log (TSV/JSON), dnsmasq, BIND, Unbound, JSON lines,")
	fmt.Println("                      generic \"[TIME] SRC QNAME QTYPE [RCODE] [SIZE]\"")
	fmt.Println("                      pcap: Ethernet/VLAN, raw IP, SLL/SLL2; IPv4/IPv6; UDP + TCP/53")
	fmt.Println()
	sec("OPTIONS")
	fmt.Println("    --threshold N     minimum score (0-100) to report (default 25)")
	fmt.Println("    --format FMT      txt|md|json|csv|sarif|html     --output FILE    --no-color")
	fmt.Println("    --baseline FILE   what changed since an earlier JSON report")
	fmt.Println("    --compare A,B     compare two JSON reports")
	fmt.Println("    --demo  --selftest  --version  -h")
	fmt.Println()
	sec("EXAMPLES")
	fmt.Println("    ODNSTunnel --input /opt/zeek/logs/current/dns.log")
	fmt.Println("    ODNSTunnel --input capture.pcapng --threshold 40")
	fmt.Println("    ODNSTunnel --input /var/log/dnsmasq.log --format json --output dns.json")
	fmt.Println("    ODNSTunnel --input query.log --format sarif --output dns.sarif")
	fmt.Println("    sudo tcpdump -i eth0 -w dns.pcap port 53   # capture, then: --input dns.pcap")
	fmt.Println("    ODNSTunnel --demo")
	fmt.Println()
	fmt.Println("  " + col("EXIT CODES", CY+B) + "  0 done · 1 unreadable input · 2 wrong usage · 3 critical or high finding")
	fmt.Println("  " + col("ATT&CK", CY+B) + "  T1071.004 DNS · T1572 Protocol Tunneling · T1048.003 Exfiltration · T1029")
	line(66)
}

func main() {
	flag.Usage = usage
	for _, a := range os.Args[1:] {
		if a == "-h" || a == "--help" || a == "help" {
			usage()
			return
		}
	}
	flag.Parse()
	if *fNoColor {
		noColor = true
	}
	if f, err := chooseFormat(*fFormat, *fOutput); err != nil {
		errMsg(err.Error())
		os.Exit(2)
	} else {
		*fFormat = f
	}
	if *fCompare != "" {
		os.Exit(compareFiles(*fCompare, *fFormat, *fOutput))
	}
	in := *fInput
	if in == "" {
		in = *fLog
	}
	if in == "" {
		in = *fPcap
	}
	switch {
	case *fVersion:
		fmt.Printf("%s v%s — %s\n", APPNAME, VERSION, SUITE)
		fmt.Printf("Author : %s\nWebsite: %s\n", AUTHOR, WEBSITE)
		fmt.Println("Build  : Go stdlib, static (CGO disabled)")
	case *fSelfTest:
		if !runSelfTest() {
			os.Exit(1)
		}
	case *fDemo:
		runDemo()
	case in != "":
		qs, f, w, err := loadInput(in)
		if err != nil {
			errMsg(err.Error())
			os.Exit(1)
		}
		if len(qs) == 0 {
			errMsg("no DNS queries found in " + in)
			for _, x := range w {
				warnMsg(x)
			}
			os.Exit(1)
		}
		a := analyzeQueries(in, f, qs, *fThresh, w)
		if *fBaseline != "" {
			os.Exit(compareWith(*fBaseline, a.report(), *fFormat, *fOutput))
		}
		if err := writeOutput(*fOutput, renderReport(*fFormat, a.report())); err != nil {
			errMsg(err.Error())
			os.Exit(1)
		}
		if a.report().Summary.Critical+a.report().Summary.High > 0 {
			os.Exit(3)
		}
	case len(os.Args) > 1:
		usage()
	default:
		interactive()
	}
}

func printProfiles(ps []Profile, n int) {
	var rows [][]string
	for i, p := range ps {
		if i >= n {
			break
		}
		tag := p.Tool
		if p.Benign {
			tag = "known service"
		}
		rows = append(rows, []string{truncStr(p.Src, 15), truncStr(p.Domain, 24), strconv.Itoa(p.Queries), strconv.Itoa(p.UniqueSubs),
			fmt.Sprintf("%.0f", p.AvgSubLen), fmt.Sprintf("%.0f%%", p.EncodedFrac*100), humanBytesI(p.ExfilBytes), fmt.Sprintf("%.0f", p.Score), tag})
	}
	table([]string{"CLIENT", "DOMAIN", "Q", "SUBS", "LEN", "ENC", "EXFIL", "SCORE", "NOTE"}, rows)
}

func showAnalysis(a *analysis) {
	lastAnalysis = a
	sectionHeader(fmt.Sprintf("Client → domain profiles (%d queries, format %s)", len(a.qs), a.format))
	printProfiles(a.profiles, 15)
	for _, w := range a.warns {
		warnMsg(w)
	}
	fmt.Println()
	sectionHeader("Findings")
	r := a.report()
	printFindingsTable(r.Findings)
	printSummary(r.Summary)
}

func runDemo() {
	a := analyzeQueries("synthetic-demo", "synthetic", demoDNSQueries(), *fThresh, nil)
	if *fOutput == "" && strings.ToLower(*fFormat) != "txt" {
		if err := writeOutput("", renderReport(*fFormat, a.report())); err != nil {
			errMsg(err.Error())
			os.Exit(1)
		}
		return
	}
	banner()
	okMsg("ODNSTunnel demonstration — normal browsing, CDN + DNSBL lookups, an iodine-style NULL tunnel and a dnscat2-style TXT beacon")
	fmt.Println()
	showAnalysis(a)
	if len(a.profiles) > 0 {
		fmt.Println()
		sectionHeader("Score breakdown — " + a.profiles[0].Src + " → " + a.profiles[0].Domain)
		fmt.Print(scoreBreakdown(a.profiles[0]))
	}
	if *fOutput != "" {
		if err := writeOutput(*fOutput, renderReport(*fFormat, a.report())); err != nil {
			errMsg(err.Error())
			os.Exit(1)
		}
	}
}
