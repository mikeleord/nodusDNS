// Package realip: the real address of whoever arrives through a proxy.
//
// Two cases, each with its own list of trusted proxies (Settings › Protocols):
//   - HTTP reverse proxy (nginx, Caddy, Traefik…): X-Forwarded-For and
//     X-Forwarded-Proto;
//   - TCP proxy (HAProxy, nginx stream…): PROXY protocol, version 1 or 2.
//
// From anyone else both are ignored: a client cannot pretend to be another
// address.
package realip

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"
)

// Nets: the trusted networks, read at every use (they change from the panel).
type Nets func() []netip.Prefix

func (n Nets) has(a netip.Addr) bool {
	if n == nil || !a.IsValid() {
		return false
	}
	a = a.Unmap().WithZone("")
	for _, p := range n() {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

// ParseNets reads networks already checked (separated by spaces).
func ParseNets(s string) []netip.Prefix {
	var out []netip.Prefix
	for _, f := range strings.Fields(s) {
		if p, err := netip.ParsePrefix(f); err == nil {
			out = append(out, p)
		}
	}
	return out
}

type ctxKey struct{}

type via struct{ https bool }

// Forwarded: does the request come from a trusted reverse proxy?
func Forwarded(r *http.Request) bool {
	_, ok := r.Context().Value(ctxKey{}).(via)
	return ok
}

// Secure: does the browser use HTTPS, here or up to the reverse proxy?
func Secure(r *http.Request) bool {
	if v, ok := r.Context().Value(ctxKey{}).(via); ok && v.https {
		return true
	}
	return r.TLS != nil
}

// Handler puts in RemoteAddr the real address of whoever comes from a trusted
// reverse proxy; for the others it removes the headers.
func Handler(trusted Nets, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !trusted.has(addr(r.RemoteAddr)) {
			for _, h := range []string{"X-Forwarded-For", "X-Forwarded-Proto", "X-Forwarded-Host", "X-Real-Ip", "Forwarded"} {
				r.Header.Del(h)
			}
			next.ServeHTTP(w, r)
			return
		}
		// from the right: the last one was written by the proxy, the earlier ones by anyone
		var list []string
		for _, h := range r.Header.Values("X-Forwarded-For") {
			list = append(list, strings.Split(h, ",")...)
		}
		client := ""
		for i := len(list) - 1; i >= 0; i-- {
			a := addr(strings.TrimSpace(list[i]))
			if !a.IsValid() {
				break
			}
			client = net.JoinHostPort(a.Unmap().String(), "0")
			if !trusted.has(a) {
				break
			}
		}
		proto := r.Header.Values("X-Forwarded-Proto")
		v := via{}
		if len(proto) > 0 {
			p := strings.Split(proto[len(proto)-1], ",")
			v.https = strings.EqualFold(strings.TrimSpace(p[len(p)-1]), "https")
		}
		r = r.WithContext(context.WithValue(r.Context(), ctxKey{}, v))
		if client != "" {
			r.RemoteAddr = client
		}
		next.ServeHTTP(w, r)
	})
}

// addr: "1.2.3.4", "1.2.3.4:5", "::1", "[::1]" or "[::1]:5".
func addr(s string) netip.Addr {
	if ap, err := netip.ParseAddrPort(s); err == nil {
		return ap.Addr()
	}
	a, _ := netip.ParseAddr(strings.Trim(s, "[]"))
	return a
}

// ---- PROXY protocol ----

const headerTimeout = 5 * time.Second

// Listener reads the PROXY line of trusted proxies; whoever does not send it passes with
// its own address.
func Listener(l net.Listener, trusted Nets) net.Listener { return &listener{l, trusted} }

type listener struct {
	net.Listener
	trusted Nets
}

func (l *listener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil || !l.trusted.has(addr(c.RemoteAddr().String())) {
		return c, err
	}
	return &conn{Conn: c, r: bufio.NewReaderSize(c, 4096), remote: c.RemoteAddr()}, nil
}

// conn reads the header when first needed, not in Accept: a slow
// proxy does not stop the others.
type conn struct {
	net.Conn
	r      *bufio.Reader
	once   sync.Once
	remote net.Addr
	err    error
}

func (c *conn) init() {
	c.once.Do(func() {
		c.Conn.SetReadDeadline(time.Now().Add(headerTimeout))
		a, err := readHeader(c.r)
		c.Conn.SetReadDeadline(time.Time{})
		if err != nil {
			c.err = err
		} else if a != nil {
			c.remote = a
		}
	})
}

func (c *conn) Read(b []byte) (int, error) {
	c.init()
	if c.err != nil {
		return 0, c.err
	}
	return c.r.Read(b)
}

func (c *conn) RemoteAddr() net.Addr {
	c.init()
	return c.remote
}

var sigV2 = []byte("\r\n\r\n\x00\r\nQUIT\n")

var errHeader = errors.New("PROXY protocol: invalid header")

// readHeader: nil, nil if there is no header (or it does not give an
// address: LOCAL, UNKNOWN).
func readHeader(r *bufio.Reader) (net.Addr, error) {
	b, err := r.Peek(1)
	if err != nil {
		return nil, err
	}
	switch b[0] {
	case 'P': // also POST, PUT… in HTTP
		if b, err := r.Peek(6); err != nil || string(b) != "PROXY " {
			return nil, nil
		}
		var line []byte
		for len(line) < 107 { // maximum length of version 1
			c, err := r.ReadByte()
			if err != nil {
				return nil, err
			}
			line = append(line, c)
			if c == '\n' {
				break
			}
		}
		if !bytes.HasSuffix(line, []byte("\r\n")) {
			return nil, errHeader
		}
		f := strings.Split(string(line[:len(line)-2]), " ")
		if len(f) >= 2 && f[1] == "UNKNOWN" {
			return nil, nil
		}
		if len(f) != 6 || f[1] != "TCP4" && f[1] != "TCP6" {
			return nil, errHeader
		}
		ap, err := netip.ParseAddrPort(net.JoinHostPort(f[2], f[4]))
		if err != nil {
			return nil, errHeader
		}
		return net.TCPAddrFromAddrPort(ap), nil
	case '\r':
		if b, err := r.Peek(16); err != nil || !bytes.Equal(b[:12], sigV2) {
			return nil, nil
		}
		h := make([]byte, 16)
		if _, err := readFull(r, h); err != nil {
			return nil, err
		}
		n := int(binary.BigEndian.Uint16(h[14:]))
		if h[12]>>4 != 2 || n > 2048 {
			return nil, errHeader
		}
		body := make([]byte, n)
		if _, err := readFull(r, body); err != nil {
			return nil, err
		}
		if h[12]&0xf == 0 { // LOCAL: health checks of the proxy itself
			return nil, nil
		}
		switch {
		case h[13]>>4 == 1 && n >= 12:
			return net.TCPAddrFromAddrPort(netip.AddrPortFrom(netip.AddrFrom4([4]byte(body[:4])), binary.BigEndian.Uint16(body[8:]))), nil
		case h[13]>>4 == 2 && n >= 36:
			return net.TCPAddrFromAddrPort(netip.AddrPortFrom(netip.AddrFrom16([16]byte(body[:16])).Unmap(), binary.BigEndian.Uint16(body[32:]))), nil
		}
		return nil, nil
	}
	return nil, nil
}

func readFull(r *bufio.Reader, b []byte) (int, error) {
	n := 0
	for n < len(b) {
		k, err := r.Read(b[n:])
		n += k
		if err != nil {
			return n, err
		}
	}
	return n, nil
}
