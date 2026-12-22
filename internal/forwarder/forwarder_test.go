package forwarder

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
	"golang.org/x/net/dns/dnsmessage"
)

func testCert(t *testing.T, name string) (tls.Certificate, *x509.CertPool) {
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		DNSNames: []string{name}, IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	c, _ := x509.ParseCertificate(der)
	pool := x509.NewCertPool()
	pool.AddCert(c)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: k}, pool
}

// reply: A 192.0.2.1; for "big." an answer larger than 1232 bytes.
func reply(t *testing.T, q []byte) []byte {
	if q[0] != 0 || q[1] != 0 {
		t.Error("ID not reset towards the forwarder")
	}
	var m dnsmessage.Message
	if err := m.Unpack(q); err != nil {
		t.Error(err)
		return nil
	}
	n := 1
	if strings.HasPrefix(m.Questions[0].Name.String(), "big.") {
		n = 200
	}
	m.Response, m.Additionals = true, nil
	for i := range n {
		m.Answers = append(m.Answers, dnsmessage.Resource{Header: dnsmessage.ResourceHeader{Name: m.Questions[0].Name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: 60},
			Body: &dnsmessage.AResource{A: [4]byte{192, 0, 2, byte(i + 1)}}})
	}
	b, _ := m.Pack()
	return b
}

func dohServer(t *testing.T, cert tls.Certificate) string {
	s := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Host != "dns.test" || r.URL.Path != "/dns-query" || r.ProtoMajor != 2 {
			t.Errorf("DoH query: %s %s %s", r.Host, r.URL.Path, r.Proto)
		}
		b, _ := io.ReadAll(r.Body)
		w.Header().Set("Content-Type", "application/dns-message")
		w.Write(reply(t, b))
	}))
	s.TLS = &tls.Config{Certificates: []tls.Certificate{cert}}
	s.EnableHTTP2 = true
	s.StartTLS()
	t.Cleanup(s.Close)
	return s.Listener.Addr().String()
}

func doqServer(t *testing.T, cert tls.Certificate) string {
	ln, err := quic.ListenAddr("127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}, NextProtos: []string{"doq"}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept(context.Background())
			if err != nil {
				return
			}
			go func() {
				for {
					st, err := c.AcceptStream(context.Background())
					if err != nil {
						return
					}
					go func() {
						q, err := readMsg(st)
						if err != nil {
							return
						}
						if _, err := st.Read(make([]byte, 1)); err != io.EOF {
							t.Errorf("DoQ: the question does not close the stream: %v", err)
						}
						writeMsg(st, reply(t, q))
						st.Close()
					}()
				}
			}()
		}
	}()
	return ln.Addr().String()
}

func question(name string, size int) []byte {
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: 0xbeef, RecursionDesired: true})
	b.StartQuestions()
	b.Question(dnsmessage.Question{Name: dnsmessage.MustNewName(name), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET})
	b.StartAdditionals()
	var h dnsmessage.ResourceHeader
	h.SetEDNS0(size, dnsmessage.RCodeSuccess, true)
	b.OPTResource(h, dnsmessage.OPTResource{})
	q, _ := b.Finish()
	return q
}

func freeAddr(t *testing.T) string {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().String()
}

func askUDP(t *testing.T, addr string, q []byte) dnsmessage.Message {
	t.Helper()
	var m dnsmessage.Message
	for range 20 { // the service is still starting
		c, _ := net.Dial("udp", addr)
		c.SetDeadline(time.Now().Add(6 * time.Second))
		c.Write(q)
		buf := make([]byte, 65535)
		n, err := c.Read(buf)
		c.Close()
		if err != nil {
			time.Sleep(50 * time.Millisecond)
			continue
		}
		if err := m.Unpack(buf[:n]); err != nil {
			t.Fatal(err)
		}
		return m
	}
	t.Fatalf("%s does not answer", addr)
	return m
}

func TestRun(t *testing.T) {
	cert, pool := testCert(t, "dns.test")
	dead := freeAddr(t)
	list := []Server{
		{Listen: freeAddr(t), Name: "h", Proto: DoH, Host: "dns.test", Path: "/dns-query", Addrs: []string{dead, dohServer(t, cert)}},
		{Listen: freeAddr(t), Name: "q", Proto: DoQ, Host: "dns.test", Addrs: []string{doqServer(t, cert)}},
	}
	file := filepath.Join(t.TempDir(), FileName)
	save := func(l []Server) {
		b, _ := json.Marshal(l)
		os.WriteFile(file+".tmp", b, 0o644)
		os.Rename(file+".tmp", file)
	}
	save(list)
	done := make(chan error)
	go func() { done <- run(context.Background(), file, pool, 20*time.Millisecond) }()
	for _, s := range list {
		m := askUDP(t, s.Listen, question("example.com.", 1232))
		if m.ID != 0xbeef || m.RCode != 0 || len(m.Answers) != 1 {
			t.Errorf("%s: %+v", s.Proto, m)
		}
		// large answer: only TC over UDP, whole over TCP
		if m := askUDP(t, s.Listen, question("big.example.com.", 1232)); !m.Truncated || len(m.Answers) != 0 {
			t.Errorf("%s: large answer not truncated", s.Proto)
		}
		c, err := net.Dial("tcp", s.Listen)
		if err != nil {
			t.Fatal(err)
		}
		writeMsg(c, question("big.example.com.", 1232))
		b, err := readMsg(c)
		c.Close()
		var big dnsmessage.Message
		if err != nil || big.Unpack(b) != nil || len(big.Answers) != 200 {
			t.Errorf("%s in TCP: %v, %d record", s.Proto, err, len(big.Answers))
		}
	}
	// wrong name: never an answer, only SERVFAIL
	wrong := list[0]
	wrong.Host = "other.test"
	save([]Server{wrong})
	deadline := time.Now().Add(5 * time.Second)
	for {
		m := askUDP(t, wrong.Listen, question("example.com.", 1232))
		if m.RCode == dnsmessage.RCodeServerFailure && len(m.Answers) == 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("certificate of another name accepted")
		}
		time.Sleep(50 * time.Millisecond)
	}
	os.Remove(file)
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("the service does not stop without the file")
	}
}

func TestProbe(t *testing.T) {
	cert, pool := testCert(t, "dns.test")
	for _, s := range []Server{
		{Proto: DoH, Host: "dns.test", Path: "/dns-query", Addrs: []string{dohServer(t, cert)}},
		{Proto: DoQ, Host: "dns.test", Addrs: []string{doqServer(t, cert)}},
	} {
		if err := probe(context.Background(), s, pool); err != nil {
			t.Errorf("%s: %v", s.Proto, err)
		}
		if err := probe(context.Background(), s, nil); err == nil {
			t.Errorf("%s: unknown authority accepted", s.Proto)
		}
		s.Host = "other.test"
		if err := probe(context.Background(), s, pool); err == nil || !strings.Contains(err.Error(), "other.test") {
			t.Errorf("%s: wrong name: %v", s.Proto, err)
		}
	}
}
