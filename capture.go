package main

import (
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"net"
	"strings"
	"time"
)

// ---- packet capture ------------------------------------------------------------

var dnsTypeNums = map[string]int{"A": 1, "NS": 2, "CNAME": 5, "SOA": 6, "NULL": 10, "PTR": 12, "HINFO": 13, "MX": 15,
	"TXT": 16, "AAAA": 28, "SRV": 33, "NAPTR": 35, "OPT": 41, "DS": 43, "RRSIG": 46, "DNSKEY": 48, "SVCB": 64,
	"HTTPS": 65, "SPF": 99, "AXFR": 252, "ANY": 255, "CAA": 257, "PRIVATE": 65399}

func dnsTypeName(n int) string {
	for k, v := range dnsTypeNums {
		if v == n && k != "PRIVATE" {
			return k
		}
	}
	if n >= 65280 {
		return "PRIVATE"
	}
	return fmt.Sprintf("TYPE%d", n)
}

func dnsRCodeName(c int) string {
	if s, ok := map[int]string{0: "NOERROR", 1: "FORMERR", 2: "SERVFAIL", 3: "NXDOMAIN", 4: "NOTIMP", 5: "REFUSED"}[c]; ok {
		return s
	}
	return fmt.Sprintf("RCODE%d", c)
}

type capPkt struct {
	ts   time.Time
	link int
	data []byte
}

// readCapture parses classic pcap (both byte orders, µs/ns) and pcapng.
func readCapture(b []byte) ([]capPkt, error) {
	if len(b) < 24 {
		return nil, errors.New("file too small for a capture")
	}
	switch binary.LittleEndian.Uint32(b) {
	case 0xa1b2c3d4, 0xd4c3b2a1, 0xa1b23c4d, 0x4d3cb2a1:
		var bo binary.ByteOrder = binary.LittleEndian
		m := binary.LittleEndian.Uint32(b)
		if m == 0xd4c3b2a1 || m == 0x4d3cb2a1 {
			bo = binary.BigEndian
		}
		nano := m == 0xa1b23c4d || m == 0x4d3cb2a1
		link := int(bo.Uint32(b[20:]))
		var out []capPkt
		for off := 24; off+16 <= len(b); {
			sec, frac := bo.Uint32(b[off:]), bo.Uint32(b[off+4:])
			n := int(bo.Uint32(b[off+8:]))
			off += 16
			if n < 0 || off+n > len(b) {
				break
			}
			ns := int64(frac) * 1000
			if nano {
				ns = int64(frac)
			}
			out = append(out, capPkt{time.Unix(int64(sec), ns), link, b[off : off+n]})
			off += n
		}
		return out, nil
	case 0x0a0d0d0a:
		var out []capPkt
		var bo binary.ByteOrder = binary.LittleEndian
		var links []int
		var tsres []float64
		for off := 0; off+12 <= len(b); {
			if binary.LittleEndian.Uint32(b[off:]) == 0x0a0d0d0a && off+12 <= len(b) {
				if binary.LittleEndian.Uint32(b[off+8:]) == 0x1a2b3c4d {
					bo = binary.LittleEndian
				} else {
					bo = binary.BigEndian
				}
				links, tsres = nil, nil
			}
			typ, blen := bo.Uint32(b[off:]), int(bo.Uint32(b[off+4:]))
			if blen < 12 || off+blen > len(b) {
				break
			}
			body := b[off+8 : off+blen-4]
			switch typ {
			case 1: // IDB
				if len(body) >= 8 {
					links = append(links, int(bo.Uint16(body)))
					res := 1e-6
					for o := 8; o+4 <= len(body); {
						code, l := bo.Uint16(body[o:]), int(bo.Uint16(body[o+2:]))
						if code == 0 || o+4+l > len(body) {
							break
						}
						if code == 9 && l >= 1 {
							v := body[o+4]
							if v&0x80 != 0 {
								res = math.Pow(2, -float64(v&0x7f))
							} else {
								res = math.Pow(10, -float64(v))
							}
						}
						o += 4 + (l+3)&^3
					}
					tsres = append(tsres, res)
				}
			case 6: // EPB
				if len(body) >= 20 {
					iface := int(bo.Uint32(body))
					ts := uint64(bo.Uint32(body[4:]))<<32 | uint64(bo.Uint32(body[8:]))
					cl := int(bo.Uint32(body[12:]))
					if iface < len(links) && 20+cl <= len(body) {
						secs := float64(ts) * tsres[iface]
						out = append(out, capPkt{time.Unix(0, int64(secs*1e9)), links[iface], body[20 : 20+cl]})
					}
				}
			case 3: // SPB
				if len(body) >= 4 && len(links) > 0 {
					out = append(out, capPkt{time.Time{}, links[0], body[4:]})
				}
			}
			off += blen
		}
		return out, nil
	}
	return nil, errors.New("not a pcap/pcapng file")
}

// ipPayload strips the link layer and returns (src, dst, proto, transport payload).
func ipPayload(link int, d []byte) (string, string, int, []byte, bool) {
	switch link {
	case 1: // Ethernet (+ VLAN tags)
		if len(d) < 14 {
			return "", "", 0, nil, false
		}
		et, off := binary.BigEndian.Uint16(d[12:]), 14
		for (et == 0x8100 || et == 0x88a8) && len(d) >= off+4 {
			et, off = binary.BigEndian.Uint16(d[off+2:]), off+4
		}
		if et != 0x0800 && et != 0x86dd {
			return "", "", 0, nil, false
		}
		d = d[off:]
	case 113: // Linux SLL
		if len(d) < 16 {
			return "", "", 0, nil, false
		}
		d = d[16:]
	case 276: // Linux SLL2
		if len(d) < 20 {
			return "", "", 0, nil, false
		}
		d = d[20:]
	case 0, 108: // BSD loopback / NULL
		if len(d) < 4 {
			return "", "", 0, nil, false
		}
		d = d[4:]
	case 101, 12, 14, 228, 229: // raw IP
	default:
		return "", "", 0, nil, false
	}
	if len(d) < 1 {
		return "", "", 0, nil, false
	}
	switch d[0] >> 4 {
	case 4:
		ihl := int(d[0]&0x0f) * 4
		if len(d) < 20 || ihl < 20 || len(d) < ihl {
			return "", "", 0, nil, false
		}
		if binary.BigEndian.Uint16(d[6:])&0x1fff != 0 {
			return "", "", 0, nil, false // non-first fragment
		}
		tl := int(binary.BigEndian.Uint16(d[2:]))
		if tl < ihl || tl > len(d) {
			tl = len(d)
		}
		return net.IP(d[12:16]).String(), net.IP(d[16:20]).String(), int(d[9]), d[ihl:tl], true
	case 6:
		if len(d) < 40 {
			return "", "", 0, nil, false
		}
		nh, off := int(d[6]), 40
		for (nh == 0 || nh == 43 || nh == 60) && len(d) >= off+8 { // hop-by-hop, routing, dest-opts
			nh, off = int(d[off]), off+8+int(d[off+1])*8
		}
		if off > len(d) {
			return "", "", 0, nil, false
		}
		return net.IP(d[8:24]).String(), net.IP(d[24:40]).String(), nh, d[off:], true
	}
	return "", "", 0, nil, false
}

// readDNSName decodes a (possibly compressed) name at off; returns name and
// the offset after the name in the original position.
func readDNSName(b []byte, off int) (string, int, error) {
	var labels []string
	end, hops := -1, 0
	for {
		if off >= len(b) {
			return "", 0, errors.New("truncated name")
		}
		l := int(b[off])
		switch {
		case l == 0:
			if end < 0 {
				end = off + 1
			}
			return strings.Join(labels, "."), end, nil
		case l&0xc0 == 0xc0:
			if off+1 >= len(b) || hops > 30 {
				return "", 0, errors.New("bad compression pointer")
			}
			if end < 0 {
				end = off + 2
			}
			off = int(binary.BigEndian.Uint16(b[off:]) & 0x3fff)
			hops++
		default:
			if off+1+l > len(b) {
				return "", 0, errors.New("label overflow")
			}
			labels = append(labels, string(b[off+1:off+1+l]))
			off += 1 + l
		}
	}
}

type dnsMsg struct {
	id       uint16
	response bool
	rcode    int
	qname    string
	qtype    int
	size     int
}

func parseDNSMsg(b []byte) (dnsMsg, bool) {
	if len(b) < 12 || binary.BigEndian.Uint16(b[4:]) < 1 {
		return dnsMsg{}, false
	}
	if (b[2]>>3)&0x0f != 0 { // only standard queries
		return dnsMsg{}, false
	}
	name, off, err := readDNSName(b, 12)
	if err != nil || off+4 > len(b) {
		return dnsMsg{}, false
	}
	return dnsMsg{id: binary.BigEndian.Uint16(b), response: b[2]&0x80 != 0, rcode: int(b[3] & 0x0f),
		qname: normName(name), qtype: int(binary.BigEndian.Uint16(b[off:])), size: len(b)}, true
}

// extractDNSFromCapture turns packets into queries, attaching each response's
// rcode/size to its query (same client, txid and name). Responses whose query
// was not captured become queries attributed to the client they were sent to.
func extractDNSFromCapture(pkts []capPkt) ([]DNSQuery, int) {
	var out []DNSQuery
	open := map[string]int{}
	tcpMsgs := 0
	for _, p := range pkts {
		src, dst, proto, pl, ok := ipPayload(p.link, p.data)
		if !ok {
			continue
		}
		var sport, dport int
		var msgs [][]byte
		switch proto {
		case 17:
			if len(pl) < 8 {
				continue
			}
			sport, dport = int(binary.BigEndian.Uint16(pl)), int(binary.BigEndian.Uint16(pl[2:]))
			msgs = [][]byte{pl[8:]}
		case 6:
			if len(pl) < 20 {
				continue
			}
			sport, dport = int(binary.BigEndian.Uint16(pl)), int(binary.BigEndian.Uint16(pl[2:]))
			doff := int(pl[12]>>4) * 4
			if doff < 20 || doff > len(pl) {
				continue
			}
			seg := pl[doff:]
			for len(seg) >= 2 { // length-prefixed messages fully inside this segment
				l := int(binary.BigEndian.Uint16(seg))
				if l == 0 || 2+l > len(seg) {
					break
				}
				msgs = append(msgs, seg[2:2+l])
				seg = seg[2+l:]
				tcpMsgs++
			}
		default:
			continue
		}
		if sport != 53 && dport != 53 {
			continue
		}
		for _, raw := range msgs {
			m, ok := parseDNSMsg(raw)
			if !ok {
				continue
			}
			if !m.response {
				key := fmt.Sprintf("%s|%d|%s", src, m.id, m.qname)
				out = append(out, DNSQuery{Time: p.ts, HasTime: !p.ts.IsZero(), Src: src, QName: m.qname, QType: dnsTypeName(m.qtype), Size: m.size})
				open[key] = len(out) - 1
				continue
			}
			key := fmt.Sprintf("%s|%d|%s", dst, m.id, m.qname)
			if i, has := open[key]; has {
				out[i].RCode = dnsRCodeName(m.rcode)
				if m.size > out[i].Size {
					out[i].Size = m.size
				}
				delete(open, key)
			} else {
				out = append(out, DNSQuery{Time: p.ts, HasTime: !p.ts.IsZero(), Src: dst, QName: m.qname, QType: dnsTypeName(m.qtype), RCode: dnsRCodeName(m.rcode), Size: m.size})
			}
		}
	}
	return out, tcpMsgs
}
