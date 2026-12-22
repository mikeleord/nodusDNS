// Package tlsui: certificate for the web page over HTTPS. It uses the one of
// nodusDNS (Settings › Certificates) if there is one; otherwise it creates a
// self-signed one, saved so the browser remembers the exception.
package tlsui

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// selfOrg: marks the self-signed certificates of nodusDNS.
const selfOrg = "nodusDNS (self-signed)"

type Provider struct {
	ACMEDir string          // <data_dir>/tls (fullchain.pem, privkey.pem)
	OwnDir  string          // <data_dir>/ui-tls (self-signed)
	Names   func() []string // names and IPs to put in the self-signed one

	// HSTS: tells the browser to use only HTTPS, but only when the
	// certificate is valid for the requested name (never with the self-signed one).
	HSTS  bool
	Roots *x509.CertPool // nil = system authorities

	mu      sync.Mutex
	vcert   *tls.Certificate // last verified certificate
	vok     bool
	cert    *tls.Certificate
	checked time.Time
	stamp   time.Time
	gen     uint64 // grows at every new certificate
}

// Config: without session tickets, because a browser resuming an
// old session would keep seeing the previous certificate.
func (p *Provider) Config() *tls.Config {
	return &tls.Config{MinVersion: tls.VersionTLS12, GetCertificate: p.get, SessionTicketsDisabled: true}
}

type genKey struct{}

func (p *Provider) current() uint64 {
	p.get(nil)
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.gen
}

// ConnContext marks each connection with the current certificate.
func (p *Provider) ConnContext(ctx context.Context, _ net.Conn) context.Context {
	return context.WithValue(ctx, genKey{}, p.current())
}

// Wrap closes, after the response, the connections opened with a certificate
// that has changed in the meantime: the browser reconnects with the new one.
func (p *Provider) Wrap(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if g, ok := r.Context().Value(genKey{}).(uint64); ok && g != p.current() {
			w.Header().Set("Connection", "close")
		}
		if p.HSTS && r.TLS != nil && p.trusted(r.Host) {
			w.Header().Set("Strict-Transport-Security", "max-age=2592000") // 30 days
		}
		h.ServeHTTP(w, r)
	})
}

// trusted: does a browser accept the certificate in use for this name? With an
// IP no: HSTS applies only to names.
func (p *Provider) trusted(host string) bool {
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	if host == "" || net.ParseIP(strings.Trim(host, "[]")) != nil {
		return false
	}
	c, err := p.get(nil)
	if err != nil || c.Leaf == nil {
		return false
	}
	p.mu.Lock()
	if p.vcert != c {
		inter := x509.NewCertPool()
		for _, der := range c.Certificate[1:] {
			if ic, err := x509.ParseCertificate(der); err == nil {
				inter.AddCert(ic)
			}
		}
		_, err := c.Leaf.Verify(x509.VerifyOptions{Intermediates: inter, Roots: p.Roots})
		p.vcert, p.vok = c, err == nil
	}
	ok := p.vok
	p.mu.Unlock()
	return ok && time.Now().Before(c.Leaf.NotAfter) && c.Leaf.VerifyHostname(host) == nil
}

func (p *Provider) get(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.cert != nil && time.Since(p.checked) < 30*time.Second {
		return p.cert, nil
	}
	p.checked = time.Now()
	chain, key := filepath.Join(p.ACMEDir, "fullchain.pem"), filepath.Join(p.ACMEDir, "privkey.pem")
	if st, err := os.Stat(chain); err == nil {
		if p.cert != nil && st.ModTime().Equal(p.stamp) {
			return p.cert, nil
		}
		if c, err := tls.LoadX509KeyPair(chain, key); err == nil && c.Leaf != nil && time.Now().Before(c.Leaf.NotAfter) {
			p.cert, p.stamp = &c, st.ModTime()
			p.gen++
			return p.cert, nil
		}
	}
	if p.cert != nil && p.stamp.IsZero() {
		return p.cert, nil // self-signed already loaded
	}
	c, err := p.selfSigned()
	if err != nil {
		return nil, err
	}
	p.cert, p.stamp = c, time.Time{}
	p.gen++
	return c, nil
}

func (p *Provider) selfSigned() (*tls.Certificate, error) {
	chain, key := filepath.Join(p.OwnDir, "cert.pem"), filepath.Join(p.OwnDir, "key.pem")
	if c, err := tls.LoadX509KeyPair(chain, key); err == nil && c.Leaf != nil && time.Until(c.Leaf.NotAfter) > 30*24*time.Hour {
		return &c, nil
	}
	if err := os.MkdirAll(p.OwnDir, 0o700); err != nil {
		return nil, err
	}
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120))
	tpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: "nodusDNS", Organization: []string{selfOrg}},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().AddDate(2, 0, 0),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{"localhost"},
	}
	if p.Names != nil {
		for _, n := range p.Names() {
			if ip := net.ParseIP(n); ip != nil {
				tpl.IPAddresses = append(tpl.IPAddresses, ip)
			} else if n != "" {
				tpl.DNSNames = append(tpl.DNSNames, n)
			}
		}
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &k.PublicKey, k)
	if err != nil {
		return nil, err
	}
	kd, _ := x509.MarshalECPrivateKey(k)
	if err := os.WriteFile(key, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kd}), 0o600); err != nil {
		return nil, err
	}
	if err := os.WriteFile(chain, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		return nil, err
	}
	c, err := tls.LoadX509KeyPair(chain, key)
	return &c, err
}

// Ensure: a single certificate for panel and dnsdist. If in ACMEDir there
// is no valid certificate (issued or uploaded from Settings ›
// Certificates), it puts there the self-signed one of the page and writes
// ACMEDir/reload: nodusdns-tls.path installs it for dnsdist too (DoT,
// DoQ, DoH3). An expiring self-signed one is made again.
func (p *Provider) Ensure() error {
	chain, key := filepath.Join(p.ACMEDir, "fullchain.pem"), filepath.Join(p.ACMEDir, "privkey.pem")
	if c, err := tls.LoadX509KeyPair(chain, key); err == nil && c.Leaf != nil {
		self := len(c.Leaf.Subject.Organization) > 0 && c.Leaf.Subject.Organization[0] == selfOrg
		if !self && time.Now().Before(c.Leaf.NotAfter) {
			return nil // real certificate
		}
		if self && time.Until(c.Leaf.NotAfter) > 30*24*time.Hour {
			return nil
		}
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if _, err := p.selfSigned(); err != nil {
		return err
	}
	if err := os.MkdirAll(p.ACMEDir, 0o700); err != nil {
		return err
	}
	for src, dst := range map[string]string{"cert.pem": chain, "key.pem": key} {
		b, err := os.ReadFile(filepath.Join(p.OwnDir, src))
		if err != nil {
			return err
		}
		if err := os.WriteFile(dst+".tmp", b, 0o600); err != nil {
			return err
		}
		if err := os.Rename(dst+".tmp", dst); err != nil {
			return err
		}
	}
	p.cert, p.checked = nil, time.Time{}
	return os.WriteFile(filepath.Join(p.ACMEDir, "reload"), []byte(time.Now().Format(time.RFC3339)+"\n"), 0o600)
}
