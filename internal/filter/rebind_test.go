package filter

import (
	"bytes"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"nodusdns/internal/cdb"
	"nodusdns/internal/store"
)

// fakeUpstream answers as a public DNS would: ans[name] is an IP,
// or "alias>IP" for an answer going through a CNAME, or "slow"
// for an empty answer arriving after 1 s. It listens on UDP and, on the same
// port, on TCP (dnsdist forwards over TCP the queries arrived over TCP or DoT).
func fakeUpstream(t *testing.T, ans map[string]string) int {
	c, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	port := c.LocalAddr().(*net.UDPAddr).Port
	answer := func(q []byte) ([]byte, bool) {
		var m dnsmessage.Message
		if m.Unpack(q) != nil || len(m.Questions) != 1 {
			return nil, false
		}
		qu := m.Questions[0]
		r := dnsmessage.Message{Header: dnsmessage.Header{ID: m.ID, Response: true, RecursionDesired: true, RecursionAvailable: true}, Questions: m.Questions}
		slow := false
		if qu.Class == dnsmessage.ClassCHAOS {
			r.Answers = append(r.Answers, dnsmessage.Resource{Header: dnsmessage.ResourceHeader{Name: qu.Name, Class: qu.Class, TTL: 60},
				Body: &dnsmessage.TXTResource{TXT: []string{"secret version"}}})
		} else if v, ok := ans[strings.ToLower(strings.TrimSuffix(qu.Name.String(), "."))]; ok && v == "slow" {
			slow = true
		} else if ok {
			name := qu.Name
			if alias, ip, found := strings.Cut(v, ">"); found {
				to := dnsmessage.MustNewName(alias + ".")
				r.Answers = append(r.Answers, dnsmessage.Resource{Header: dnsmessage.ResourceHeader{Name: name, Class: qu.Class, TTL: 60}, Body: &dnsmessage.CNAMEResource{CNAME: to}})
				name, v = to, ip
			}
			h := dnsmessage.ResourceHeader{Name: name, Class: qu.Class, TTL: 60}
			if a := netip.MustParseAddr(v); a.Is4() {
				r.Answers = append(r.Answers, dnsmessage.Resource{Header: h, Body: &dnsmessage.AResource{A: a.As4()}})
			} else {
				r.Answers = append(r.Answers, dnsmessage.Resource{Header: h, Body: &dnsmessage.AAAAResource{AAAA: a.As16()}})
			}
		}
		for _, x := range m.Additionals {
			if x.Header.Type == dnsmessage.TypeOPT { // EDNS in, EDNS out
				r.Additionals = append(r.Additionals, dnsmessage.Resource{Header: x.Header, Body: &dnsmessage.OPTResource{}})
			}
		}
		b, err := r.Pack()
		if err != nil {
			return nil, false
		}
		return b, slow
	}
	go func() {
		buf := make([]byte, 4096)
		for {
			n, from, err := c.ReadFrom(buf)
			if err != nil {
				return
			}
			b, slow := answer(buf[:n])
			if b == nil {
				continue
			}
			if slow {
				go func() { time.Sleep(time.Second); c.WriteTo(b, from) }()
				continue
			}
			c.WriteTo(b, from)
		}
	}()
	// TCP on the same port: if it is taken, UDP only
	if l, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", port)); err == nil {
		t.Cleanup(func() { l.Close() })
		go func() {
			for {
				conn, err := l.Accept()
				if err != nil {
					return
				}
				go func() {
					defer conn.Close()
					var mu sync.Mutex
					send := func(b []byte) {
						mu.Lock()
						defer mu.Unlock()
						conn.Write(append([]byte{byte(len(b) >> 8), byte(len(b))}, b...))
					}
					for {
						var l [2]byte
						if _, err := io.ReadFull(conn, l[:]); err != nil {
							return
						}
						q := make([]byte, int(l[0])<<8|int(l[1]))
						if _, err := io.ReadFull(conn, q); err != nil {
							return
						}
						b, slow := answer(q)
						if b == nil {
							continue
						}
						if slow {
							go func() { time.Sleep(time.Second); send(b) }()
							continue
						}
						send(b)
					}
				}()
			}
		}()
	}
	return port
}

func ask(addr, name string, typ dnsmessage.Type, class dnsmessage.Class) (dnsmessage.Message, error) {
	var r dnsmessage.Message
	q := dnsmessage.Message{Header: dnsmessage.Header{ID: 7, RecursionDesired: true},
		Questions: []dnsmessage.Question{{Name: dnsmessage.MustNewName(name + "."), Type: typ, Class: class}}}
	b, err := q.Pack()
	if err != nil {
		return r, err
	}
	c, err := net.Dial("udp", addr)
	if err != nil {
		return r, err
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := c.Write(b); err != nil {
		return r, err
	}
	buf := make([]byte, 4096)
	n, err := c.Read(buf)
	if err != nil {
		return r, err
	}
	return r, r.Unpack(buf[:n])
}

// Test with the real dnsdist and the real rules: with the protection on a
// public domain cannot answer with a home address, except local
// zones, forwards and domains chosen by the user.
func TestRebindDnsdist(t *testing.T) {
	bin, err := exec.LookPath("dnsdist")
	if err != nil {
		t.Skip("dnsdist not installed")
	}
	ans := map[string]string{"127.0.0.1.nip.io": "127.0.0.1", "192.168.1.1.nip.io": "192.168.1.1", "10.0.0.1.sslip.io": "10.0.0.1"}
	blocked := []string{"127.0.0.1.nip.io", "192.168.1.1.nip.io", "10.0.0.1.sslip.io"}
	var passed []string
	for i, ip := range []string{"127.0.0.1", "127.255.0.1", "0.0.0.0", "0.1.2.3", "10.1.2.3", "172.16.0.1", "172.31.255.1", "192.168.0.1",
		"169.254.1.1", "100.64.0.1", "100.127.0.1", "::", "::1", "fc00::1", "fdff::1", "fe80::1", "febf::1", "::ffff:192.168.1.1", "::ffff:127.0.0.1"} {
		n := fmt.Sprintf("home%d.public.example", i)
		ans[n], blocked = ip, append(blocked, n)
	}
	for i, ip := range []string{"9.9.9.9", "172.15.0.1", "172.32.0.1", "192.167.1.1", "100.63.0.1", "100.128.0.1", "2001:db8::1", "::ffff:9.9.9.9"} {
		n := fmt.Sprintf("outside%d.public.example", i)
		ans[n], passed = ip, append(passed, n)
	}
	// an alias to an allowed name does not make the public domain allowed
	for n, v := range map[string]string{"alias1.public.example": "192-168-1-1.abc.plex.direct>192.168.1.1", "alias2.public.example": "nas.localzone.example>192.168.1.2",
		"alias3.public.example": "nas.allowed.example>192.168.1.3"} {
		ans[n], blocked = v, append(blocked, n)
	}
	for n, v := range map[string]string{"nas.localzone.example": "192.168.1.2", "allowed.example": "192.168.1.3", "nas.allowed.example": "192.168.1.3",
		"www.allowed.example": "other.public.example>192.168.1.4", "192-168-1-1.abc.plex.direct": "192.168.1.1"} {
		ans[n], passed = v, append(passed, n)
	}
	up := fakeUpstream(t, ans)

	dir := t.TempDir()
	st, err := store.Open(filepath.Join(dir, "t.db"), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	m, err := New(st, dir, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if err := m.SetMode("nxdomain"); err != nil {
		t.Fatal(err)
	}
	if err := m.Rebuild(false); err != nil {
		t.Fatal(err)
	}
	if _, err := m.SetRebindOK("allowed.example"); err != nil {
		t.Fatal(err)
	}
	if err := cdb.WriteFile(filepath.Join(dir, "private.cdb"), []string{"localzone.example"}, []byte("1")); err != nil {
		t.Fatal(err)
	}

	l, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.LocalAddr().String()
	l.Close()
	lua, _ := filepath.Abs("../../deploy/dnsdist-nodusdns.lua")
	conf := filepath.Join(dir, "dnsdist.conf")
	os.WriteFile(conf, []byte(fmt.Sprintf("setLocal(%q)\nsetACL({\"127.0.0.0/8\"})\nnewServer({address=\"127.0.0.1:%d\"}):setUp()\nndDataDir = %q\nndLoggerAddr = \"127.0.0.1:9\"\ndofile(%q)\n",
		addr, up, dir+"/", lua)), 0o600)
	logf, _ := os.Create(filepath.Join(dir, "dnsdist.log"))
	defer logf.Close()
	cmd := exec.Command(bin, "--supervised", "--disable-syslog", "-C", conf)
	cmd.Stdout, cmd.Stderr = logf, logf
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { cmd.Process.Kill(); cmd.Wait() }()
	// ready when it has read block_mode (within a few seconds)
	for end := time.Now().Add(15 * time.Second); ; time.Sleep(200 * time.Millisecond) {
		if r, err := ask(addr, "home0.public.example", dnsmessage.TypeA, dnsmessage.ClassINET); err == nil && r.RCode == dnsmessage.RCodeNameError {
			break
		}
		if time.Now().After(end) {
			b, _ := os.ReadFile(logf.Name())
			t.Fatalf("dnsdist not ready:\n%s", b)
		}
	}

	query := func(n string) dnsmessage.Message {
		typ := dnsmessage.TypeA
		if v := ans[n]; strings.Contains(v[strings.Index(v, ">")+1:], ":") {
			typ = dnsmessage.TypeAAAA
		}
		r, err := ask(addr, n, typ, dnsmessage.ClassINET)
		if err != nil {
			t.Errorf("%s: %v", n, err)
		}
		return r
	}
	for _, n := range blocked {
		if r := query(n); r.RCode != dnsmessage.RCodeNameError || len(r.Answers) != 0 {
			t.Errorf("%s (%s) should have been dropped: %v", n, ans[n], r.Answers)
		}
	}
	for _, n := range passed {
		if r := query(n); r.RCode != dnsmessage.RCodeSuccess || len(r.Answers) == 0 {
			t.Errorf("%s (%s) should have passed: %v", n, ans[n], r.RCode)
		}
	}
	for _, n := range []string{"version.bind", "version.server", "version.pdns", "id.server", "hostname.bind"} {
		if r, err := ask(addr, n, dnsmessage.TypeTXT, dnsmessage.ClassCHAOS); err != nil || r.RCode != dnsmessage.RCodeRefused || len(r.Answers) != 0 {
			t.Errorf("CHAOS %s: %v %v %v, want REFUSED", n, err, r.RCode, r.Answers)
		}
	}
}

// The answer that replaces a blocked one (rebinding, alias of a blocked
// name) carries the whole Extended DNS Error and nothing after it.
func TestBlockedAnswerEDE(t *testing.T) {
	lab := newDnsdistLab(t, func(m *Manager, dir string) {
		if err := cdb.WriteFile(filepath.Join(dir, "block.cdb"), []string{"list.example"}, []byte("1")); err != nil {
			t.Fatal(err)
		}
	})
	overUDP := func(q []byte) ([]byte, error) {
		c, err := net.Dial("udp", lab.udp)
		if err != nil {
			return nil, err
		}
		defer c.Close()
		c.SetDeadline(time.Now().Add(3 * time.Second))
		if _, err := c.Write(q); err != nil {
			return nil, err
		}
		b := make([]byte, 4096)
		n, err := c.Read(b)
		return b[:n], err
	}
	overDoH := func(q []byte) ([]byte, error) {
		r, err := lab.hc.Post("http://"+lab.doh+"/dns-query", "application/dns-message", bytes.NewReader(q))
		if err != nil {
			return nil, err
		}
		defer r.Body.Close()
		if r.StatusCode != http.StatusOK {
			return nil, fmt.Errorf("HTTP %d", r.StatusCode)
		}
		return io.ReadAll(r.Body)
	}
	for _, name := range []string{"rebind.example", "alias.example"} {
		q := dnsmessage.Message{Header: dnsmessage.Header{ID: 7, RecursionDesired: true},
			Questions:   []dnsmessage.Question{{Name: dnsmessage.MustNewName(name + "."), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}},
			Additionals: []dnsmessage.Resource{{Header: dnsmessage.ResourceHeader{Name: dnsmessage.MustNewName("."), Type: dnsmessage.TypeOPT, Class: 1232}, Body: &dnsmessage.OPTResource{}}}}
		b, err := q.Pack()
		if err != nil {
			t.Fatal(err)
		}
		for _, p := range []struct {
			proto string
			send  func([]byte) ([]byte, error)
			want  string
		}{{"DNS", overUDP, "\x00\x0fnodusDNS"}, {"DoH", overDoH, "\x00\x11nodusDNS"}} {
			raw, err := p.send(b)
			var r dnsmessage.Message
			if err == nil {
				err = r.Unpack(raw)
			}
			if err != nil || len(r.Additionals) != 1 {
				t.Errorf("%s %s: %v, %+v", name, p.proto, err, r)
				continue
			}
			o, _ := r.Additionals[0].Body.(*dnsmessage.OPTResource)
			if o == nil || len(o.Options) != 1 || o.Options[0].Code != 15 || string(o.Options[0].Data) != p.want {
				t.Errorf("%s %s: EDNS options %+v, want EDE %q", name, p.proto, o, p.want)
				continue
			}
			// the option is the last thing in the message: nothing may follow it
			if !bytes.HasSuffix(raw, o.Options[0].Data) {
				t.Errorf("%s %s: extra bytes at the end: %x", name, p.proto, raw)
			}
		}
	}
}
