package notify

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"math/big"
	"net"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// fakeSMTP: minimal in-memory SMTP server. Records AUTH, MAIL, RCPT and DATA.
type fakeSMTP struct {
	ln       net.Listener
	tlsConf  *tls.Config // for STARTTLS
	mu       sync.Mutex
	auth     string
	from     string
	rcpt     []string
	data     string
	sawTLS   bool
	rejectTo string
}

func newFake(t *testing.T, implicitTLS bool) *fakeSMTP {
	t.Helper()
	f := &fakeSMTP{tlsConf: selfSigned(t)}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	if implicitTLS {
		ln = tls.NewListener(ln, f.tlsConf)
	}
	f.ln = ln
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go f.serve(c, implicitTLS)
		}
	}()
	return f
}

func (f *fakeSMTP) port() int { return f.ln.Addr().(*net.TCPAddr).Port }

func (f *fakeSMTP) serve(c net.Conn, isTLS bool) {
	defer c.Close()
	r, w := bufio.NewReader(c), bufio.NewWriter(c)
	say := func(s string) { w.WriteString(s + "\r\n"); w.Flush() }
	say("220 fake ESMTP")
	for {
		line, err := r.ReadString('\n')
		if err != nil {
			return
		}
		line = strings.TrimRight(line, "\r\n")
		cmd := strings.ToUpper(strings.SplitN(line, " ", 2)[0])
		switch cmd {
		case "EHLO", "HELO":
			w.WriteString("250-fake\r\n")
			if !isTLS {
				w.WriteString("250-STARTTLS\r\n")
			}
			say("250 AUTH PLAIN")
		case "STARTTLS":
			say("220 go")
			tc := tls.Server(c, f.tlsConf)
			if tc.Handshake() != nil {
				return
			}
			c, isTLS = tc, true
			r, w = bufio.NewReader(c), bufio.NewWriter(c)
			f.mu.Lock()
			f.sawTLS = true
			f.mu.Unlock()
		case "AUTH":
			p := strings.Fields(line)
			b, _ := base64.StdEncoding.DecodeString(p[len(p)-1])
			f.mu.Lock()
			f.auth = strings.ReplaceAll(string(b), "\x00", "|")
			f.mu.Unlock()
			say("235 ok")
		case "MAIL":
			f.mu.Lock()
			f.from = line
			f.mu.Unlock()
			say("250 ok")
		case "RCPT":
			if f.rejectTo != "" && strings.Contains(line, f.rejectTo) {
				say("550 unknown")
				continue
			}
			f.mu.Lock()
			f.rcpt = append(f.rcpt, line)
			f.mu.Unlock()
			say("250 ok")
		case "DATA":
			say("354 go")
			var sb strings.Builder
			for {
				l, err := r.ReadString('\n')
				if err != nil {
					return
				}
				if l == ".\r\n" {
					break
				}
				sb.WriteString(l)
			}
			f.mu.Lock()
			f.data = sb.String()
			f.mu.Unlock()
			say("250 queued")
		case "QUIT":
			say("221 hello")
			return
		default:
			say("250 ok")
		}
	}
}

func selfSigned(t *testing.T) *tls.Config {
	t.Helper()
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "fake"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)}}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	return &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: k}}}
}

func TestEmailSecurityModes(t *testing.T) {
	for _, sec := range []string{SecNone, SecStartTLS, SecTLS} {
		t.Run(sec, func(t *testing.T) {
			f := newFake(t, sec == SecTLS)
			n := New(filepath.Join(t.TempDir(), "notify.json"))
			c := Conf{Email: Email{On: true, Host: "127.0.0.1", Port: f.port(), Security: sec, User: "home", Password: "secret",
				From: "nodusDNS <dns@home.example>", To: ParseRecipients("mum@home.example, josé@home.example"), Insecure: true}}
			if err := n.Save(c); err != nil {
				t.Fatal(err)
			}
			if err := n.Send(context.Background(), "Test alert", "🔔 It works.\nSecond line: café."); err != nil {
				t.Fatal(err)
			}
			f.mu.Lock()
			defer f.mu.Unlock()
			if f.auth != "|home|secret" || !strings.Contains(f.from, "<dns@home.example>") || len(f.rcpt) != 2 {
				t.Fatalf("auth=%q from=%q rcpt=%v", f.auth, f.from, f.rcpt)
			}
			if f.sawTLS != (sec == SecStartTLS) {
				t.Errorf("STARTTLS used=%v", f.sawTLS)
			}
			for _, want := range []string{"Subject: Test alert", "To: mum@home.example, josé@home.example",
				"Content-Type: text/plain; charset=utf-8", "Auto-Submitted: auto-generated", "Second line: caf=C3=A9."} {
				if !strings.Contains(f.data, want) {
					t.Errorf("message without %q:\n%s", want, f.data)
				}
			}
		})
	}
}

func TestEmailConfig(t *testing.T) {
	n := New(filepath.Join(t.TempDir(), "notify.json"))
	ok := Email{On: true, Host: "smtp.example.com", Port: 587, Security: SecStartTLS, User: "u", Password: "p",
		From: "dns@example.com", To: []string{"a@example.com"}}
	if err := n.Save(Conf{Email: ok}); err != nil {
		t.Fatal(err)
	}
	// empty password: the saved one stays (same server and user)
	ok2 := ok
	ok2.Password = ""
	if err := n.Save(Conf{Email: ok2}); err != nil || n.Conf().Email.Password != "p" {
		t.Fatalf("password not kept: %v", err)
	}
	// user changed without password: refused
	ok3 := ok2
	ok3.User = "other"
	if n.Save(Conf{Email: ok3}) == nil {
		t.Error("new user without password accepted")
	}
	for name, mod := range map[string]func(*Email){
		"server":     func(e *Email) { e.Host = "smtp://x" },
		"port":       func(e *Email) { e.Port = 0 },
		"security":   func(e *Email) { e.Security = "ssl3" },
		"sender":     func(e *Email) { e.From = "not an address" },
		"recipients": func(e *Email) { e.To = nil },
		"recipient":  func(e *Email) { e.To = []string{"a@b.it", "broken"} },
	} {
		e := ok
		mod(&e)
		if n.Save(Conf{Email: e}) == nil {
			t.Errorf("invalid %s accepted", name)
		}
	}
	// off: no checks
	if err := n.Save(Conf{Email: Email{Host: "x y"}}); err != nil {
		t.Errorf("email off: %v", err)
	}
}

func TestEmailRejectedRecipient(t *testing.T) {
	f := newFake(t, false)
	f.rejectTo = "nobody@"
	e := Email{On: true, Host: "127.0.0.1", Port: f.port(), Security: SecNone, From: "dns@home.example",
		To: []string{"ok@home.example", "nobody@home.example"}}
	err := sendEmail(context.Background(), e, "x", "y")
	if err == nil || !strings.Contains(err.Error(), "nobody@home.example") {
		t.Fatalf("want an error on the recipient: %v", err)
	}
}
