package tlsui

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// HSTS only with a certificate valid for the requested name.
func TestHSTS(t *testing.T) {
	hsts := func(p *Provider, host string) bool {
		r := httptest.NewRequest("GET", "https://"+host+"/", nil)
		r.TLS = &tls.ConnectionState{}
		w := httptest.NewRecorder()
		p.Wrap(http.NotFoundHandler()).ServeHTTP(w, r)
		return w.Header().Get("Strict-Transport-Security") != ""
	}
	self := &Provider{ACMEDir: t.TempDir(), OwnDir: t.TempDir(), HSTS: true, Names: func() []string { return []string{"dns.example.com"} }}
	if err := self.Ensure(); err != nil {
		t.Fatal(err)
	}
	if hsts(self, "dns.example.com") {
		t.Error("HSTS with the self-signed one")
	}

	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		DNSNames: []string{"dns.example.com"}, IsCA: true, BasicConstraintsValid: true}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	leaf, _ := x509.ParseCertificate(der)
	kd, _ := x509.MarshalECPrivateKey(k)
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "fullchain.pem"), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600)
	os.WriteFile(filepath.Join(dir, "privkey.pem"), pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kd}), 0o600)
	roots := x509.NewCertPool()
	roots.AddCert(leaf)
	ok := &Provider{ACMEDir: dir, OwnDir: t.TempDir(), HSTS: true, Roots: roots}
	for host, want := range map[string]bool{"dns.example.com": true, "dns.example.com:443": true, "other.example.com": false, "10.0.0.1": false, "[::1]:443": false} {
		if hsts(ok, host) != want {
			t.Errorf("%s: HSTS %v, want %v", host, !want, want)
		}
	}
	ok.HSTS = false
	if hsts(ok, "dns.example.com") {
		t.Error("HSTS even when off")
	}
}
