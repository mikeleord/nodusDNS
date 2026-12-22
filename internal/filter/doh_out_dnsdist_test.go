package filter

// DoH forwarders through the real dnsdist: the queries of the Recursor on
// ndDoHOut must go out in DoH, never back to the Recursor, without being
// filtered or counted a second time; the servers change without restart.

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// dohForwarder: a DoH server for dns.test that answers every name with the
// home address 192.168.7.7; returns its address, the CA file and the counter.
func dohForwarder(t *testing.T, dir string) (string, string, *atomic.Int32) {
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		DNSNames: []string{"dns.test"}, IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	ca := filepath.Join(dir, "ca.pem")
	os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600)
	var n atomic.Int32
	s := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		var m dnsmessage.Message
		if r.URL.Path != "/my-path" || m.Unpack(b) != nil || len(m.Questions) != 1 {
			w.WriteHeader(400)
			return
		}
		if m.Questions[0].Name.String() != "a.root-servers.net." { // health check of dnsdist
			n.Add(1)
		}
		m.Response, m.RecursionAvailable, m.Additionals = true, true, nil
		m.Answers = []dnsmessage.Resource{{Header: dnsmessage.ResourceHeader{Name: m.Questions[0].Name, Class: dnsmessage.ClassINET, TTL: 60},
			Body: &dnsmessage.AResource{A: [4]byte{192, 168, 7, 7}}}}
		b, _ = m.Pack()
		w.Header().Set("Content-Type", "application/dns-message")
		w.Write(b)
	}))
	s.TLS = &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: k}}}
	s.EnableHTTP2 = true
	s.StartTLS()
	t.Cleanup(s.Close)
	return s.Listener.Addr().String(), ca, &n
}

// countLog: the query log; counts the messages of dnsdist.
func countLog(t *testing.T) (string, *atomic.Int32) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	var n atomic.Int32
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				for {
					var h [2]byte
					if _, err := io.ReadFull(c, h[:]); err != nil {
						return
					}
					if _, err := io.CopyN(io.Discard, c, int64(h[0])<<8|int64(h[1])); err != nil {
						return
					}
					n.Add(1)
				}
			}()
		}
	}()
	return l.Addr().String(), &n
}

func TestDoHOutDnsdist(t *testing.T) {
	out := freePort(t)
	logAddr, logged := countLog(t)
	var srv string
	var asked *atomic.Int32
	set := func(dir, lines string) {
		f := filepath.Join(dir, "doh_out.txt")
		os.WriteFile(f+".tmp", []byte(lines), 0o600)
		os.Rename(f+".tmp", f)
	}
	lab := newDnsdistLabConf(t, func(m *Manager, dir string) {
		// a personal block written as an expression: its rule goes on top while running
		os.WriteFile(filepath.Join(dir, "regex.txt"), []byte("UB ^blocked\\.example\\.?$\n"), 0o600)
	}, func(dir string) string {
		var ca string
		srv, ca, asked = dohForwarder(t, dir)
		set(dir, srv+" dns.test /my-path\n")
		return fmt.Sprintf("ndLoggerAddr = %q\nndDoHOut = %q\nndDoHOutCA = %q\nsetServFailWhenNoServer(true)\n", logAddr, out, ca)
	})
	if lab.logHas("1 groups of wildcard") == "" {
		t.Fatalf("regex.txt not read:\n%s", lab.dump())
	}
	// the log arrives in the background: wait until it is still
	settle := func() int32 {
		for n := logged.Load(); ; {
			time.Sleep(1500 * time.Millisecond)
			if m := logged.Load(); m == n {
				return n
			} else {
				n = m
			}
		}
	}
	lab.ask("127.0.0.1", "", "public.example")
	before := settle()
	if before == 0 {
		t.Fatal("the queries of the devices are not in the log")
	}
	// public.example would be 9.9.9.9 from the Recursor; the home address and the
	// blocked name pass untouched: filters and checks are for the way of the device
	good := func(name string) bool {
		m, err := ask(out, name, dnsmessage.TypeA, dnsmessage.ClassINET)
		if err != nil || len(m.Answers) != 1 {
			return false
		}
		a, ok := m.Answers[0].Body.(*dnsmessage.AResource)
		return ok && a.A == [4]byte{192, 168, 7, 7}
	}
	names := []string{"public.example", "blocked.example", "other.example"}
	for _, n := range names {
		if !good(n) {
			t.Errorf("%s: not the answer of the DoH forwarder\n%s", n, lab.dump())
		}
	}
	if n := asked.Load(); n != int32(len(names)) {
		t.Errorf("the DoH forwarder got %d queries, want %d", n, len(names))
	}
	if n := settle(); n != before {
		t.Errorf("DoH forwarder queries counted twice: %d more in the log", n-before)
	}

	// changed while running
	wait := func(want bool) bool {
		for end := time.Now().Add(10 * time.Second); time.Now().Before(end); time.Sleep(300 * time.Millisecond) {
			if good("public.example") == want {
				return true
			}
		}
		return false
	}
	for _, c := range []struct {
		what, lines string
		want        bool
	}{
		{"certificate of another name", srv + " other.test /my-path\n", false},
		{"back to the right one", srv + " dns.test /my-path\n", true},
		{"no forwarder", "", false},
		{"bad line ignored", "bad line\n" + srv + " dns.test /my-path\n", true},
	} {
		set(lab.dir, c.lines)
		if !wait(c.want) {
			t.Fatalf("%s: answers = %v\n%s", c.what, !c.want, lab.dump())
		}
	}
	if m, err := ask(out, "public.example", dnsmessage.TypeA, dnsmessage.ClassINET); err != nil || m.RCode != 0 {
		t.Errorf("%v %v", m.RCode, err)
	}
}
