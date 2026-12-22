package resolver

// "Query a name" tool: a DNS query as dig would do, with the
// answers in a form that can be imported into a local zone.

import (
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"net/netip"
	"strings"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"nodusdns/internal/store"
)

// QueryTypes: the types that can be asked from the page.
var QueryTypes = []string{"A", "AAAA", "CNAME", "MX", "TXT", "NS", "SRV", "PTR", "SOA", "CAA", "HTTPS", "SVCB", "TLSA", "SSHFP", "URI"}

var typeNum = map[string]uint16{"A": 1, "NS": 2, "CNAME": 5, "SOA": 6, "PTR": 12, "MX": 15, "TXT": 16, "AAAA": 28,
	"SRV": 33, "SSHFP": 44, "TLSA": 52, "SVCB": 64, "HTTPS": 65, "URI": 256, "CAA": 257}

func typeName(t dnsmessage.Type) string {
	for n, v := range typeNum {
		if uint16(t) == v {
			return n
		}
	}
	return fmt.Sprintf("TYPE%d", t)
}

// Answer: a record of the answer. Rec is filled if the record can be
// imported into a local zone.
type Answer struct {
	Section string // answer, authority
	Name    string
	Type    string
	TTL     uint32
	Data    string
	Rec     *store.ZoneRecord
}

type QueryResult struct {
	Server   string
	Name     string
	Type     string
	RCode    string
	AD       bool // DNSSEC verified
	EDE      string
	Duration time.Duration
	Answers  []Answer
}

var edeNames = map[uint16]string{0: "other", 1: "unsupported DNSKEY algorithm", 3: "expired answer",
	4: "modified answer", 5: "DNSSEC indeterminate", 6: "DNSSEC invalid", 7: "expired signature",
	9: "DNSKEY missing", 10: "RRSIG missing", 15: "blocked", 16: "censored", 17: "filtered",
	18: "prohibited", 20: "servers not reachable", 22: "no server reachable", 23: "network error"}

// Query asks server (ip:port) for name/qtype.
func Query(server, name, qtype string) (QueryResult, error) {
	res := QueryResult{Server: server, Type: strings.ToUpper(qtype)}
	n := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(name)), ".")
	// an IP address becomes the reverse query (PTR)
	if ip, err := netip.ParseAddr(n); err == nil {
		n, res.Type = reverseName(ip), "PTR"
	}
	res.Name = n
	t, ok := typeNum[res.Type]
	if !ok {
		return res, fmt.Errorf("unsupported type: %q", qtype)
	}
	qn, err := dnsmessage.NewName(n + ".")
	if err != nil || n == "" {
		return res, fmt.Errorf("invalid name: %q", name)
	}
	// AD in the question: the server tells whether the answer is DNSSEC-validated,
	// without sending the signatures (no DO)
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: uint16(rand.Uint32()), RecursionDesired: true, AuthenticData: true})
	b.EnableCompression()
	b.StartQuestions()
	b.Question(dnsmessage.Question{Name: qn, Type: dnsmessage.Type(t), Class: dnsmessage.ClassINET})
	b.StartAdditionals()
	var opt dnsmessage.ResourceHeader
	opt.SetEDNS0(1232, 0, false)
	b.OPTResource(opt, dnsmessage.OPTResource{})
	q, err := b.Finish()
	if err != nil {
		return res, err
	}

	start := time.Now()
	raw, err := exchange("udp", server, q)
	if err == nil && len(raw) > 2 && raw[2]&0x02 != 0 { // TC: too large, retry over TCP
		raw, err = exchange("tcp", server, q)
	}
	res.Duration = time.Since(start).Round(time.Millisecond)
	if err != nil {
		return res, err
	}

	var p dnsmessage.Parser
	h, err := p.Start(raw)
	if err != nil {
		return res, err
	}
	res.RCode = rcodeName(h.RCode)
	res.AD = h.AuthenticData
	p.SkipAllQuestions()
	for _, sec := range []string{"answer", "authority", "additional"} {
		for {
			var rh dnsmessage.ResourceHeader
			switch sec {
			case "answer":
				rh, err = p.AnswerHeader()
			case "authority":
				rh, err = p.AuthorityHeader()
			default:
				rh, err = p.AdditionalHeader()
			}
			if errors.Is(err, dnsmessage.ErrSectionDone) {
				break
			}
			if err != nil {
				return res, err
			}
			if rh.Type == dnsmessage.TypeOPT {
				o, err := p.OPTResource()
				if err != nil {
					return res, err
				}
				for _, op := range o.Options {
					if op.Code == 15 && len(op.Data) >= 2 {
						c := binary.BigEndian.Uint16(op.Data)
						res.EDE = fmt.Sprintf("%d %s %s", c, edeNames[c], string(op.Data[2:]))
					}
				}
				continue
			}
			a, err := answer(&p, rh)
			if err != nil {
				return res, err
			}
			if sec == "additional" || a.Type == "TYPE46" || a.Type == "TYPE47" || a.Type == "TYPE50" {
				continue // DNSSEC signatures and proofs: not needed here
			}
			a.Section = sec
			res.Answers = append(res.Answers, a)
		}
	}
	return res, nil
}

func answer(p *dnsmessage.Parser, rh dnsmessage.ResourceHeader) (Answer, error) {
	a := Answer{Name: strings.TrimSuffix(rh.Name.String(), "."), Type: typeName(rh.Type), TTL: rh.TTL}
	nm := func(n dnsmessage.Name) string {
		if n.String() == "." {
			return "."
		}
		return strings.TrimSuffix(n.String(), ".")
	}
	rec := &store.ZoneRecord{Type: a.Type}
	switch rh.Type {
	case dnsmessage.TypeA:
		r, err := p.AResource()
		if err != nil {
			return a, err
		}
		a.Data = netip.AddrFrom4(r.A).String()
		rec.Value = a.Data
	case dnsmessage.TypeAAAA:
		r, err := p.AAAAResource()
		if err != nil {
			return a, err
		}
		a.Data = netip.AddrFrom16(r.AAAA).String()
		rec.Value = a.Data
	case dnsmessage.TypeCNAME:
		r, err := p.CNAMEResource()
		if err != nil {
			return a, err
		}
		a.Data = nm(r.CNAME)
		rec.Value = a.Data + "."
	case dnsmessage.TypePTR:
		r, err := p.PTRResource()
		if err != nil {
			return a, err
		}
		a.Data = nm(r.PTR)
		rec.Value = a.Data + "."
	case dnsmessage.TypeNS:
		r, err := p.NSResource()
		if err != nil {
			return a, err
		}
		a.Data, rec = nm(r.NS), nil
	case dnsmessage.TypeMX:
		r, err := p.MXResource()
		if err != nil {
			return a, err
		}
		a.Data = fmt.Sprintf("%d %s", r.Pref, nm(r.MX))
		rec.Prio, rec.Value = int(r.Pref), strings.TrimSuffix(nm(r.MX), ".")+"."
	case dnsmessage.TypeTXT:
		r, err := p.TXTResource()
		if err != nil {
			return a, err
		}
		a.Data = strings.Join(r.TXT, "")
		rec.Value = a.Data
	case dnsmessage.TypeSRV:
		r, err := p.SRVResource()
		if err != nil {
			return a, err
		}
		a.Data = fmt.Sprintf("%d %d %d %s", r.Priority, r.Weight, r.Port, nm(r.Target))
		rec.Prio, rec.Weight, rec.Port, rec.Value = int(r.Priority), int(r.Weight), int(r.Port), nm(r.Target)+"."
	case dnsmessage.TypeSOA:
		r, err := p.SOAResource()
		if err != nil {
			return a, err
		}
		a.Data, rec = fmt.Sprintf("%s %s %d", nm(r.NS), nm(r.MBox), r.Serial), nil
	default:
		r, err := p.UnknownResource()
		if err != nil {
			return a, err
		}
		a.Data, rec = generic(a.Type, r.Data), nil
	}
	a.Rec = rec
	return a, nil
}

// generic shows the types dnsmessage does not know (CAA, TLSA, SSHFP...).
func generic(t string, d []byte) string {
	switch t {
	case "CAA":
		if len(d) > 2 && int(d[1])+2 <= len(d) {
			return fmt.Sprintf("%d %s %q", d[0], d[2:2+int(d[1])], d[2+int(d[1]):])
		}
	case "TLSA":
		if len(d) > 3 {
			return fmt.Sprintf("%d %d %d %s", d[0], d[1], d[2], hex.EncodeToString(d[3:]))
		}
	case "SSHFP":
		if len(d) > 2 {
			return fmt.Sprintf("%d %d %s", d[0], d[1], hex.EncodeToString(d[2:]))
		}
	case "URI":
		if len(d) > 4 {
			return fmt.Sprintf("%d %d %q", binary.BigEndian.Uint16(d), binary.BigEndian.Uint16(d[2:]), d[4:])
		}
	}
	return fmt.Sprintf("\\# %d %s", len(d), hex.EncodeToString(d))
}

func reverseName(ip netip.Addr) string {
	if ip.Is4() {
		b := ip.As4()
		return fmt.Sprintf("%d.%d.%d.%d.in-addr.arpa", b[3], b[2], b[1], b[0])
	}
	b := ip.As16()
	var s strings.Builder
	for i := 15; i >= 0; i-- {
		fmt.Fprintf(&s, "%x.%x.", b[i]&0xf, b[i]>>4)
	}
	return s.String() + "ip6.arpa"
}

func exchange(network, server string, q []byte) ([]byte, error) {
	c, err := net.DialTimeout(network, server, 3*time.Second)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(5 * time.Second))
	if network == "tcp" {
		m := make([]byte, 2+len(q))
		binary.BigEndian.PutUint16(m, uint16(len(q)))
		copy(m[2:], q)
		if _, err := c.Write(m); err != nil {
			return nil, err
		}
		var l [2]byte
		if _, err := io.ReadFull(c, l[:]); err != nil {
			return nil, err
		}
		buf := make([]byte, binary.BigEndian.Uint16(l[:]))
		_, err := io.ReadFull(c, buf)
		return buf, err
	}
	if _, err := c.Write(q); err != nil {
		return nil, err
	}
	buf := make([]byte, 65535)
	n, err := c.Read(buf)
	if err != nil {
		return nil, errors.New("no answer from the server")
	}
	return buf[:n], nil
}

// rcodeName: the names used by dig (NOERROR, NXDOMAIN, SERVFAIL…).
func rcodeName(r dnsmessage.RCode) string {
	switch r {
	case dnsmessage.RCodeSuccess:
		return "NOERROR"
	case dnsmessage.RCodeFormatError:
		return "FORMERR"
	case dnsmessage.RCodeServerFailure:
		return "SERVFAIL"
	case dnsmessage.RCodeNameError:
		return "NXDOMAIN"
	case dnsmessage.RCodeNotImplemented:
		return "NOTIMP"
	case dnsmessage.RCodeRefused:
		return "REFUSED"
	}
	return fmt.Sprintf("RCODE%d", int(r))
}
