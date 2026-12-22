// Package outbound: proxy for the outgoing connections of nodusDNS (lists to
// download and certificate requests), for networks that reach the Internet
// only through a proxy. DNS never goes through it.
//
// The address is in <data_dir>/proxy.conf, readable only by the app: it may
// contain a password.
package outbound

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// Proxy: the choice in use. The zero value (or nil) = direct connection.
type Proxy struct {
	path string
	mu   sync.Mutex
	u    *url.URL
}

// Open reads the saved choice.
func Open(dataDir string) (*Proxy, error) {
	p := &Proxy{path: filepath.Join(dataDir, "proxy.conf")}
	b, err := os.ReadFile(p.path)
	if errors.Is(err, os.ErrNotExist) {
		return p, nil
	}
	if err != nil {
		return p, err
	}
	p.u, err = Parse(string(b))
	return p, err
}

// Parse checks the address: http://, https:// or socks5://, with optional
// user and password. Empty = no proxy (nil).
func Parse(s string) (*url.URL, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil, nil
	}
	bad := errors.New("invalid proxy: enter for example http://10.0.0.5:3128 or socks5://10.0.0.5:1080")
	u, err := url.Parse(s)
	if err != nil {
		return nil, bad // the url.Parse error would repeat the password
	}
	switch u.Scheme {
	case "http", "https", "socks5", "socks5h":
	default:
		return nil, bad
	}
	if u.Hostname() == "" || u.Port() == "" || u.Path != "" && u.Path != "/" || u.RawQuery != "" || u.Fragment != "" {
		return nil, bad
	}
	u.Path = ""
	return u, nil
}

// Set saves the proxy and uses it right away (nil = direct connection).
func (p *Proxy) Set(u *url.URL) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if u == nil {
		if err := os.Remove(p.path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		p.u = nil
		return nil
	}
	tmp := p.path + ".tmp"
	if err := os.WriteFile(tmp, []byte(u.String()+"\n"), 0o600); err != nil {
		return err
	}
	if err := os.Rename(tmp, p.path); err != nil {
		return err
	}
	p.u = u
	return nil
}

// URL: the proxy in use, nil if there is none.
func (p *Proxy) URL() *url.URL {
	if p == nil {
		return nil
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.u
}

// Redacted: the address to show, with xxxxx instead of the password.
func (p *Proxy) Redacted() string {
	if u := p.URL(); u != nil {
		return u.Redacted()
	}
	return ""
}

// Merge: the form shows the password as xxxxx. If it comes back unchanged,
// the saved one applies.
func (p *Proxy) Merge(s string) (*url.URL, error) {
	u, err := Parse(s)
	if err != nil || u == nil {
		return u, err
	}
	if old := p.URL(); old != nil && u.String() == old.Redacted() {
		return old, nil
	}
	return u, nil
}

// Transport: HTTP connections through the proxy in use at that moment.
// Home addresses are always reached directly.
func (p *Proxy) Transport() *http.Transport {
	return transport(func(r *http.Request) (*url.URL, error) {
		if local(r.URL.Hostname()) {
			return nil, nil
		}
		return p.URL(), nil
	})
}

func transport(f func(*http.Request) (*url.URL, error)) *http.Transport {
	t := http.DefaultTransport.(*http.Transport).Clone()
	t.Proxy = f
	return t
}

func local(host string) bool {
	if a, err := netip.ParseAddr(host); err == nil {
		return a.IsLoopback() || a.IsPrivate() || a.IsLinkLocalUnicast()
	}
	return host == "localhost" || !strings.Contains(host, ".")
}

// Try tries to reach the Internet through proxy u.
func Try(ctx context.Context, u *url.URL, target string) error {
	t := transport(http.ProxyURL(u))
	defer t.CloseIdleConnections()
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodHead, target, nil)
	if err != nil {
		return err
	}
	resp, err := (&http.Client{Transport: t}).Do(req)
	if err != nil {
		var ne net.Error
		var ue *url.Error
		if errors.As(err, &ne) && ne.Timeout() {
			return errors.New("the proxy does not answer")
		}
		if errors.As(err, &ue) {
			err = ue.Err
		}
		return fmt.Errorf("the proxy does not work: %w", err)
	}
	resp.Body.Close()
	if resp.StatusCode == http.StatusProxyAuthRequired {
		return errors.New("the proxy asks for a user and password")
	}
	return nil
}
