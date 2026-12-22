package resolver

import (
	"fmt"
	"net"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// rootServers: a.root, k.root (RIPE), e.root
var rootServers = []string{"198.41.0.4:53", "193.0.14.129:53", "192.203.230.10:53"}

// RootCheck tells whether full recursion is possible: it queries the root
// servers without recursion. If the answer is not "authoritative", someone
// (router or provider) is hijacking port 53.
type RootCheck struct {
	OK     bool
	Detail string
}

func CheckRoot() RootCheck {
	var last string
	for _, srv := range rootServers {
		aa, ra, err := queryRoot(srv)
		if err != nil {
			last = fmt.Sprintf("%s: %v", srv, err)
			continue
		}
		if aa && !ra {
			return RootCheck{OK: true, Detail: "The root servers answer directly: full recursion works."}
		}
		return RootCheck{OK: false, Detail: fmt.Sprintf(
			"Non-authoritative answer from %s: outgoing port 53 is hijacked by another resolver (router or provider). Use the DoT forwarders.", srv)}
	}
	return RootCheck{OK: false, Detail: "Root servers not reachable (" + last + "). Use the DoT forwarders."}
}

func queryRoot(server string) (aa, ra bool, err error) {
	msg := dnsmessage.Message{
		Header:    dnsmessage.Header{ID: uint16(time.Now().UnixNano()), RecursionDesired: false},
		Questions: []dnsmessage.Question{{Name: dnsmessage.MustNewName("."), Type: dnsmessage.TypeNS, Class: dnsmessage.ClassINET}},
	}
	b, err := msg.Pack()
	if err != nil {
		return false, false, err
	}
	c, err := net.DialTimeout("udp", server, 2*time.Second)
	if err != nil {
		return false, false, err
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := c.Write(b); err != nil {
		return false, false, err
	}
	buf := make([]byte, 4096)
	n, err := c.Read(buf)
	if err != nil {
		return false, false, err
	}
	var p dnsmessage.Parser
	h, err := p.Start(buf[:n])
	if err != nil {
		return false, false, err
	}
	return h.Authoritative, h.RecursionAvailable, nil
}
