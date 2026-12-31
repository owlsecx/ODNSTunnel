<h1 align="center">🦉 ODNSTunnel</h1>

<p align="center"><b>DNS Tunnel Detector</b><br/>
Logs · PCAP · Entropy · Encoded Labels · Exfil Volume · Beacons · Grade</p>

<p align="center">
  <img src="https://img.shields.io/badge/Platform-Linux-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Category-ONet-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/License-GPL--3.0--only-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Go-1.22%2B-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/OwlSec-Toolkit-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Version-2.0.0-0a0a0a?style=flat-square&labelColor=b30000"/>
</p>

<p align="center">
  <a href="https://github.com/owlsecx/ODNSTunnel/releases/tag/v2.0.0"><b>⬇️ Download v2.0.0</b></a> ·
  <a href="https://owlsec.org"><b>owlsec.org</b></a>
</p>

---

> ⚠️ **AUTHORISED USE ONLY** — Analyse only DNS logs and captures from networks you
> own or have explicit written permission to review. Unauthorised use is illegal.

---

## 📌 Overview

> 🔓 **ODNSTunnel is fully open source.** The complete source code is published in
> this repository under the GNU GPL-3.0. Nothing is hidden: read it, build it, audit it.

ODNSTunnel is an offline DNS tunnelling / exfiltration / C2 detector written in Go.
It reads DNS query logs and packet captures, groups traffic by `(client,
registered-domain)` pair, and scores each pair on subdomain cardinality and
length, encoded-label share, label entropy, `TXT` / `NULL` record use, `NXDOMAIN`
rate and beacon timing. Every pair is graded from A+ to F and risky ones are
reported with MITRE ATT&CK tags. It never touches the network — it only reads the
files you give it and writes a report as `txt`, Markdown, JSON, CSV or SARIF.
Everything runs from an interactive menu, or straight from the command line for
scripts and CI.

---

## 💭 Why I built this

DNS is the one protocol almost every network lets out, which is exactly why it is
abused to tunnel data and hide command-and-control. The traffic hides in plain
sight: thousands of ordinary-looking lookups with a few long, high-entropy labels
buried among them. I wanted one small offline tool that reads a `dns.log` or a
`pcap`, tells me *which client is talking to which domain in a way that does not
look like real DNS*, and explains why — without a browser, an account or a network
connection. That is ODNSTunnel.

— Khaled.s.Haddad

---

## ✨ Features

- **Many input formats, auto-detected** — Zeek `dns.log` (TSV/JSON), dnsmasq, BIND,
  Unbound, JSON lines, and a generic `[TIME] SRC QNAME QTYPE [RCODE] [SIZE]` format
- **Packet captures** — pcap and pcapng, Ethernet / VLAN / raw IP / Linux SLL & SLL2,
  IPv4 and IPv6, DNS over UDP and TCP/53
- **Per-pair scoring** — subdomain cardinality and length, encoded-label share
  (base32/base64/hex), Shannon entropy, `TXT` / `NULL` usage, `NXDOMAIN` rate and
  beacon-timing regularity
- **Posture grading** from A+ to F with MITRE ATT&CK tagging (T1071.004 DNS,
  T1572 Protocol Tunneling, T1048.003 Exfiltration, T1029 Scheduled Transfer)
- **Benign-encoding awareness** — CDN and DNSBL lookups that look encoded but are
  legitimate are recognised and down-weighted
- **Traffic profiles** — volume histograms and per-domain breakdowns
- **Reports** as `txt`, `md`, `json`, `csv`, `sarif` or `html`
- **Interactive menu** with an in-app help page, plus a built-in demo and self-test
- Standard library only — no third-party modules, a single static binary
- **HTML report** with the client and domain table
- **Comparison** of two reports: new and resolved findings

---

## ⚙️ Requirements

- **Linux**
- From source: Go 1.22 or newer (standard library only)

---

## 📥 Install / Download

**Prebuilt Linux x86-64 binary** — download `ODNSTunnel` from the
[v2.0.0 release](https://github.com/owlsecx/ODNSTunnel/releases/tag/v2.0.0):

```bash
chmod +x ODNSTunnel
./ODNSTunnel
```

**From source:**

```bash
git clone https://github.com/owlsecx/ODNSTunnel.git
cd ODNSTunnel
go build -o ODNSTunnel .
./ODNSTunnel
# or install it into your Go bin directory:
go install github.com/owlsecx/ODNSTunnel@latest
```

---

## 🚀 Usage

Launch `ODNSTunnel` with no arguments for the interactive menu, or drive it from
the command line (input format is auto-detected):

```bash
# analyse a Zeek dns.log
ODNSTunnel --input /opt/zeek/logs/current/dns.log

# analyse a capture and raise the reporting threshold
ODNSTunnel --input capture.pcapng --threshold 40

# audit a dnsmasq log and write a JSON report
ODNSTunnel --input /var/log/dnsmasq.log --format json --output dns.json

# write a SARIF report for CI
ODNSTunnel --input query.log --format sarif --output dns.sarif

# capture live traffic first, then analyse it
sudo tcpdump -i eth0 -w dns.pcap port 53
ODNSTunnel --input dns.pcap

# see it work on synthetic data
ODNSTunnel --demo

# what is new since yesterday
ODNSTunnel --input today.pcapng --baseline yesterday.json --output today.html
```

Run `ODNSTunnel --help` for every flag.

Exit codes: `0` done, `1` unreadable input, `2` wrong usage, `3` critical or high finding.

---

---

## 🗂️ Project layout

```
main.go        command-line entry point, flag handling and screens
ui.go          terminal colours, banner, prompts, menu and tables
report.go      finding model, A+..F grading and txt/md/json/csv/sarif export
mitre.go       MITRE ATT&CK reference and tagging
util.go        statistics, bars, tables and formatting helpers
dnslog.go      DNS query-log parsing (Zeek, dnsmasq, BIND, JSON, generic)
capture.go     pcap / pcapng reader and DNS message parsing
features.go    per-pair features, entropy, encoding detection and scoring
analyze.go     analysis pipeline, input loading and demo data
tui.go         interactive menu and histograms
help.go        in-app help pages
selftest.go    built-in self-tests
compare.go     HTML report and the comparison of two reports
html.go        the page frame of the HTML report
```

---

## 🔍 Transparency

ODNSTunnel is fully open source: the complete code is in this repository, so you can
read exactly what it does. **No telemetry, no analytics, no licence check-in.**
It never contacts the network and uses only the Go standard library; it reads the
logs and captures you give it, and writes a report only when you ask for one.
Verify it yourself — read `features.go` and `capture.go`.

Release signing, GPL compliance and vulnerability reporting:
[**TRUST.md**](https://github.com/owlsecx/owl-os/blob/main/TRUST.md)

---

## 🤝 Feedback and security

Report suspected vulnerabilities privately to **team@owlsec.org**. See the [security policy](https://github.com/owlsecx/owl-os/blob/main/SECURITY.md).

For non-security bugs and suggestions, [open an issue](https://github.com/owlsecx/ODNSTunnel/issues). Pull requests are welcome.

---

## 📦 Part of OwlSec Toolkit

This tool is part of the [OwlSec collection](https://github.com/owlsecx/owl-os#tools) of 313 open-source tools. [Owl OS 1.0 Security Core](https://owlsec.org) includes 275+ original tools and 100+ industry-standard tools.

🔗 [owlsec.org](https://owlsec.org)

---

## ©️ License

© 2026 Khaled.s.Haddad / Owlsec LLC

Released under the [GNU General Public License v3.0 only](LICENSE) (SPDX: `GPL-3.0-only`).
