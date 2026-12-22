// Package dohproxy: DNS-over-HTTPS through the nodusDNS page, like
// AdGuard Home. Requests to /dns-query (also /dns-query/<path>/…)
// reach the HTTPS page and are passed to dnsdist, which listens in
// plain text only locally (HTTP/2 without TLS, ndDoHBackend in its Lua file).
// This way DoH and the panel can share the same port (443 in production).
//
// The device address goes to dnsdist in X-Forwarded-For (replaced,
// never appended: a client cannot pretend to be another address), so the
// rules and ACLs apply as for classic DNS.
package dohproxy

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"time"

	"golang.org/x/net/http2"
)

// MaxMsg: a DNS message is never larger than 65535 bytes.
const MaxMsg = 65535

// Path: the requests to forward.
func Path(p string) bool { return p == "/dns-query" || strings.HasPrefix(p, "/dns-query/") }

type Proxy struct {
	Help    http.HandlerFunc // whoever opens the address with a browser; nil = error
	Backend string           // host:port of the plain-text DoH of dnsdist
	client  *http.Client
}

func New(backend string) *Proxy {
	tr := &http2.Transport{
		AllowHTTP: true, // h2c: dnsdist listens without TLS on 127.0.0.1
		DialTLSContext: func(ctx context.Context, network, addr string, _ *tls.Config) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, network, addr)
		},
		ReadIdleTimeout: 30 * time.Second,
	}
	return &Proxy{Backend: backend, client: &http.Client{Transport: tr, Timeout: 10 * time.Second}}
}

// Wrap: /dns-query goes to dnsdist, the rest to the page.
func (p *Proxy) Wrap(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if Path(r.URL.Path) {
			p.ServeHTTP(w, r)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// Off: DoH off, /dns-query does not exist.
func Off(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if Path(r.URL.Path) {
			http.NotFound(w, r)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (p *Proxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodPost {
		w.Header().Set("Allow", "GET, POST")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if p.Help != nil && r.Method == http.MethodGet && !r.URL.Query().Has("dns") && strings.Contains(r.Header.Get("Accept"), "text/html") {
		p.Help(w, r)
		return
	}
	if len(r.URL.RawQuery) > 2*MaxMsg {
		http.Error(w, "request too large", http.StatusRequestURITooLong)
		return
	}
	var body io.Reader
	if r.Method == http.MethodPost {
		b, err := io.ReadAll(io.LimitReader(r.Body, MaxMsg+1))
		if err != nil || len(b) > MaxMsg {
			http.Error(w, "request too large", http.StatusRequestEntityTooLarge)
			return
		}
		body = bytes.NewReader(b)
	}
	out, err := http.NewRequestWithContext(r.Context(), r.Method, "http://"+p.Backend+r.URL.RequestURI(), body)
	if err != nil {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}
	for _, h := range []string{"Content-Type", "Accept", "User-Agent"} {
		if v := r.Header.Get(h); v != "" {
			out.Header.Set(h, v)
		}
	}
	out.Host = r.Host // <id>.domain identifies the device
	ip, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		ip = r.RemoteAddr
	}
	out.Header.Set("X-Forwarded-For", ip)
	resp, err := p.client.Do(out)
	if err != nil {
		http.Error(w, "DNS not reachable", http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()
	for _, h := range []string{"Content-Type", "Cache-Control", "Content-Length"} {
		if v := resp.Header.Get(h); v != "" {
			w.Header().Set(h, v)
		}
	}
	w.WriteHeader(resp.StatusCode)
	io.Copy(w, io.LimitReader(resp.Body, MaxMsg+1))
}

// Probe: an A query for name straight to dnsdist (health check).
func (p *Proxy) Probe(ctx context.Context, name string) error {
	var q []byte
	q = append(q, 0, 0, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0)
	for _, l := range strings.Split(strings.TrimSuffix(name, "."), ".") {
		q = append(q, byte(len(l)))
		q = append(q, l...)
	}
	q = append(q, 0, 0, 1, 0, 1)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet,
		"http://"+p.Backend+"/dns-query?dns="+base64.RawURLEncoding.EncodeToString(q), nil)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/dns-message")
	resp, err := p.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, MaxMsg))
	if resp.StatusCode != 200 || len(b) < 12 {
		return fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	if rc := b[3] & 0x0f; rc != 0 {
		return fmt.Errorf("rcode %d", rc)
	}
	return nil
}
