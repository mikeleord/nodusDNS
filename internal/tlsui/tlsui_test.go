package tlsui

import (
	"crypto/tls"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestEnsureSharesSelfSigned(t *testing.T) {
	dir := t.TempDir()
	p := &Provider{ACMEDir: filepath.Join(dir, "tls"), OwnDir: filepath.Join(dir, "ui-tls"), Names: func() []string { return []string{"dns.home", "10.0.0.2"} }}
	if err := p.Ensure(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, "tls", "reload")); err != nil {
		t.Fatal("reload for dnsdist missing")
	}
	shared, _ := os.ReadFile(filepath.Join(dir, "tls", "fullchain.pem"))
	own, _ := os.ReadFile(filepath.Join(dir, "ui-tls", "cert.pem"))
	if len(shared) == 0 || string(shared) != string(own) {
		t.Fatal("panel and dnsdist do not have the same certificate")
	}
	c, err := p.get(&tls.ClientHelloInfo{})
	if err != nil || c.Leaf == nil || c.Leaf.Subject.Organization[0] != selfOrg {
		t.Fatalf("page: %v", err)
	}
	// second time: nothing to redo
	os.Remove(filepath.Join(dir, "tls", "reload"))
	if err := p.Ensure(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, "tls", "reload")); err == nil {
		t.Error("redone for no reason")
	}
}

// A new certificate reaches the browser even if the connection is already
// open or resumed from an old session.
func TestNewCertOnOpenConnection(t *testing.T) {
	dir := t.TempDir()
	mk := func(name string) (a, b []byte) {
		q := &Provider{ACMEDir: t.TempDir(), OwnDir: t.TempDir(), Names: func() []string { return []string{name} }}
		if _, err := q.selfSigned(); err != nil {
			t.Fatal(err)
		}
		a, _ = os.ReadFile(filepath.Join(q.OwnDir, "cert.pem"))
		b, _ = os.ReadFile(filepath.Join(q.OwnDir, "key.pem"))
		return
	}
	put := func(name string, when time.Time) {
		c, k := mk(name)
		os.WriteFile(filepath.Join(dir, "privkey.pem"), k, 0o600)
		os.WriteFile(filepath.Join(dir, "fullchain.pem"), c, 0o600)
		os.Chtimes(filepath.Join(dir, "fullchain.pem"), when, when)
	}
	put("old.test", time.Now().Add(-time.Hour))
	p := &Provider{ACMEDir: dir, OwnDir: t.TempDir()}
	srv := httptest.NewUnstartedServer(p.Wrap(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {})))
	srv.Config.ConnContext = p.ConnContext
	srv.TLS = p.Config()
	srv.TLS.NextProtos = []string{"h2", "http/1.1"}
	srv.EnableHTTP2 = true
	srv.Config.TLSConfig = srv.TLS
	ln := srv.Listener
	go srv.Config.ServeTLS(ln, "", "")
	defer srv.Config.Close()
	for _, h2 := range []bool{false, true} {
		put("old.test", time.Now().Add(-time.Hour))
		p.checked = time.Time{}
		cl := &http.Client{Transport: &http.Transport{ForceAttemptHTTP2: h2, TLSClientConfig: &tls.Config{
			InsecureSkipVerify: true, ClientSessionCache: tls.NewLRUClientSessionCache(8)}}}
		name := func() string {
			r, err := cl.Get("https://" + ln.Addr().String() + "/")
			if err != nil {
				t.Fatal(err)
			}
			io.Copy(io.Discard, r.Body)
			r.Body.Close()
			if (r.ProtoMajor == 2) != h2 {
				t.Fatalf("protocol %s", r.Proto)
			}
			n := r.TLS.PeerCertificates[0].DNSNames
			return n[len(n)-1]
		}
		if n := name(); n != "old.test" {
			t.Fatal(n)
		}
		put("new.test", time.Now())
		p.mu.Lock()
		p.checked = time.Time{} // as after 30 seconds
		p.mu.Unlock()
		name() // this response closes the old connection
		time.Sleep(50 * time.Millisecond)
		if n := name(); n != "new.test" {
			t.Errorf("h2=%v: the browser still sees %s", h2, n)
		}
	}
}
