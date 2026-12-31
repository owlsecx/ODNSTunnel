package main

import (
	"encoding/binary"
	"fmt"
	"net"
	"strconv"
	"strings"
)

// ---- self-test -------------------------------------------------------------------------

func buildDNSMsg(id uint16, resp bool, rcode int, name string, qtype int) []byte {
	m := []byte{byte(id >> 8), byte(id), 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0}
	if resp {
		m[2], m[3] = 0x81, 0x80|byte(rcode)
	}
	for _, l := range strings.Split(name, ".") {
		m = append(m, byte(len(l)))
		m = append(m, l...)
	}
	return append(m, 0, byte(qtype>>8), byte(qtype), 0, 1)
}

func ipv4UDP(src, dst string, sp, dp int, pl []byte) []byte {
	udp := append([]byte{byte(sp >> 8), byte(sp), byte(dp >> 8), byte(dp), byte((8 + len(pl)) >> 8), byte(8 + len(pl)), 0, 0}, pl...)
	ip := []byte{0x45, 0, byte((20 + len(udp)) >> 8), byte(20 + len(udp)), 0, 0, 0, 0, 64, 17, 0, 0}
	ip = append(ip, net.ParseIP(src).To4()...)
	ip = append(ip, net.ParseIP(dst).To4()...)
	return append(ip, udp...)
}

func runSelfTest() bool {
	banner()
	pass, fail := 0, 0
	check := func(n string, ok bool, got string) {
		if ok {
			okMsg(n)
			pass++
		} else {
			errMsg(n + "  →  " + got)
			fail++
		}
	}
	// log formats
	type lc struct{ name, text, src, qname, qtype, rcode string }
	for _, c := range []lc{
		{"generic with epoch timestamp", "1730275200.25 10.1.1.1 WWW.Example.com. A NXDOMAIN 90", "10.1.1.1", "www.example.com", "A", "NXDOMAIN"},
		{"Zeek TSV", "#separator \\x09\n#fields\tts\tuid\tid.orig_h\tid.orig_p\tquery\tqtype_name\trcode_name\n1730275200.1\tC1\t10.2.2.2\t5353\tfoo.example.org\tTXT\tNOERROR", "10.2.2.2", "foo.example.org", "TXT", "NOERROR"},
		{"Zeek JSON", `{"ts":1730275200.5,"id.orig_h":"10.3.3.3","query":"a.b.c.net","qtype_name":"AAAA","rcode_name":"NXDOMAIN"}`, "10.3.3.3", "a.b.c.net", "AAAA", "NXDOMAIN"},
		{"dnsmasq + reply rcode", "Oct 30 10:00:01 gw dnsmasq[811]: query[A] x.evil.net from 192.168.1.9\nOct 30 10:00:01 gw dnsmasq[811]: reply x.evil.net is NXDOMAIN", "192.168.1.9", "x.evil.net", "A", "NXDOMAIN"},
		{"BIND query log", "30-Oct-2026 10:00:01.123 client @0x7f 10.4.4.4#41000 (q.example.com): query: q.example.com IN MX +E(0) (10.0.0.1)", "10.4.4.4", "q.example.com", "MX", ""},
		{"Unbound log-queries", "[1730275200] unbound[812:0] info: 10.5.5.5 z.example.com. TXT IN", "10.5.5.5", "z.example.com", "TXT", ""},
	} {
		qs, _, _ := parseDNSLog(c.text)
		ok := len(qs) == 1 && qs[0].Src == c.src && qs[0].QName == c.qname && qs[0].QType == c.qtype && qs[0].RCode == c.rcode
		got := fmt.Sprint(qs)
		if c.name != "BIND query log" && len(qs) == 1 {
			ok = ok && qs[0].HasTime
		}
		check("log: "+c.name, ok, got)
	}
	// capture: classic pcap, Ethernet/IPv4 query + NXDOMAIN response, then raw IPv6 and SLL
	eth := func(ip []byte) []byte { return append(make([]byte, 12), append([]byte{0x08, 0x00}, ip...)...) }
	q := ipv4UDP("10.9.9.9", "10.0.0.1", 40000, 53, buildDNSMsg(0x1234, false, 0, "abc.tunnel.example", 16))
	r := ipv4UDP("10.0.0.1", "10.9.9.9", 53, 40000, buildDNSMsg(0x1234, true, 3, "abc.tunnel.example", 16))
	pc := []byte{0xd4, 0xc3, 0xb2, 0xa1, 2, 0, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 0, 0, 1, 0, 0, 0}
	for i, p := range [][]byte{eth(q), eth(r)} {
		h := make([]byte, 16)
		binary.LittleEndian.PutUint32(h, uint32(1730275200+i))
		binary.LittleEndian.PutUint32(h[8:], uint32(len(p)))
		binary.LittleEndian.PutUint32(h[12:], uint32(len(p)))
		pc = append(append(pc, h...), p...)
	}
	pk, err := readCapture(pc)
	qs, _ := extractDNSFromCapture(pk)
	check("pcap: query paired with its NXDOMAIN response", err == nil && len(qs) == 1 && qs[0].Src == "10.9.9.9" && qs[0].RCode == "NXDOMAIN" && qs[0].QType == "TXT", fmt.Sprint(err, qs))
	v6 := buildDNSMsg(7, false, 0, "x.y.example", 1)
	udp6 := append([]byte{0x9c, 0x40, 0, 53, 0, byte(8 + len(v6)), 0, 0}, v6...)
	ip6 := append([]byte{0x60, 0, 0, 0, 0, byte(len(udp6)), 17, 64}, append(net.ParseIP("2001:db8::5").To16(), net.ParseIP("2001:db8::53").To16()...)...)
	_, _, _, pl, ok := ipPayload(101, append(ip6, udp6...))
	check("raw IPv6/UDP decoded", ok && len(pl) == len(udp6), "")
	sll := append(make([]byte, 16), q...)
	src, _, proto, _, ok := ipPayload(113, sll)
	check("Linux SLL decoded", ok && src == "10.9.9.9" && proto == 17, src)
	// features
	b, s := baseDomain("a.b.shop.example.co.uk")
	check("registered domain (co.uk)", b == "example.co.uk" && s == "a.b.shop", b+" / "+s)
	check("encoded label: hex", encKind("8f3a9c0e7d6b5a4f3e2d1c0b") == "hex", encKind("8f3a9c0e7d6b5a4f3e2d1c0b"))
	check("encoded label: base32", encKind("mzxw6ytboi2dqnrvgq3tmmbs") == "base32", encKind("mzxw6ytboi2dqnrvgq3tmmbs"))
	check("dictionary label not encoded", encKind("documentation-server") == "", encKind("documentation-server"))
	// end-to-end on the demo
	a := analyzeQueries("t", "synthetic", demoDNSQueries(), 25, nil)
	by := map[string]Profile{}
	for _, p := range a.profiles {
		by[p.Src+"|"+p.Domain] = p
	}
	io := by["10.0.0.66|tunnel-lab.net"]
	check("iodine-style tunnel scored high", io.Score >= 70 && io.Tool != "", fmt.Sprintf("%.1f %q", io.Score, io.Tool))
	dc := by["10.0.0.77|c2-lab.org"]
	check("dnscat2 fingerprint + 5 s beacon", dc.Tool == "dnscat2" && dc.BeaconSec > 4 && dc.BeaconCV < 0.1, fmt.Sprintf("%q %.1f %.2f", dc.Tool, dc.BeaconSec, dc.BeaconCV))
	noisy := 0
	for _, f := range a.fs {
		if f.Severity != SevInfo && !strings.Contains(f.Subject, "tunnel-lab.net") && !strings.Contains(f.Subject, "c2-lab.org") {
			noisy++
		}
	}
	check("normal browsing, CDN and DNSBL not alerted", noisy == 0, strconv.Itoa(noisy))
	check("CDN/DNSBL marked as known encoded service", by["10.0.0.25|spamhaus.org"].Benign, "")
	fmt.Println()
	if fail == 0 {
		okMsg(fmt.Sprintf("all %d self-tests passed", pass))
	} else {
		errMsg(fmt.Sprintf("%d passed, %d failed", pass, fail))
	}
	return fail == 0
}
