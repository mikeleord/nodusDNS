package filter

import (
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"nodusdns/internal/cdb"
)

// askUDP: a plain DNS query for an address, without retrying.
func (l *dnsdistLab) askUDP(name string) (dnsmessage.Message, error) {
	var r dnsmessage.Message
	q := dnsmessage.Message{Header: dnsmessage.Header{ID: 7, RecursionDesired: true},
		Questions: []dnsmessage.Question{{Name: dnsmessage.MustNewName(name + "."), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}}}
	b, err := q.Pack()
	if err != nil {
		return r, err
	}
	c, err := net.Dial("udp", l.udp)
	if err != nil {
		return r, err
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(time.Second))
	if _, err := c.Write(b); err != nil {
		return r, err
	}
	buf := make([]byte, 1500)
	n, err := c.Read(buf)
	if err != nil {
		return r, err
	}
	return r, r.Unpack(buf[:n])
}

// The rules and the kind of block apply from the first answer: before, wildcards
// and regular expressions let everything through for about a second after a start.
func TestRulesFromTheStart(t *testing.T) {
	for _, kind := range []string{"regex", "block", "hard", "plugin_block"} {
		t.Run(kind, func(t *testing.T) {
			lab := newDnsdistLab(t, func(m *Manager, dir string) {
				err := os.WriteFile(filepath.Join(dir, "block_mode"), []byte("nxdomain\ncname=1\nrebind=1\n"), 0o600)
				if err == nil && kind == "regex" {
					err = os.WriteFile(filepath.Join(dir, "regex.txt"), []byte("UB ^public\\.example$\n"), 0o600)
				} else if err == nil {
					err = cdb.WriteFile(filepath.Join(dir, kind+".cdb"), []string{"public.example"}, []byte("1"))
				}
				if err != nil {
					t.Fatal(err)
				}
			})
			// newDnsdistLab returns at the first answer, before the periodic reading
			if r, err := lab.askUDP("public.example"); err != nil || r.RCode != dnsmessage.RCodeNameError {
				t.Errorf("%v %v %v", r.RCode, r.Answers, err)
			}
		})
	}
}
