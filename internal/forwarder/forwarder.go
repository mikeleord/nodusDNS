// Package forwarder: DoQ forwarders, which neither the Recursor nor dnsdist can use.
//
// The Recursor talks to forwarders in plain text or in DoT, dnsdist in DoH. For DoQ
// the Recursor goes through here: each forwarder has its own local port (UDP and TCP), so the Recursor
// measures the times of each one and picks the fastest, as for the others.
// DNSSEC validation stays with the Recursor; here the certificate is always verified.
//
//	device → dnsdist → Recursor → 127.0.0.1:531x → forwarder (DoQ)
//
// DoH and DoT are here only for Probe, the trial before saving a forwarder.
//
// It runs in its own process (nodusdns -forward FILE, nodusdns-forwarder.service):
// DNS does not depend on the panel.
package forwarder

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"sync"
	"time"

	"github.com/quic-go/quic-go"
	"golang.org/x/net/http2"
)

const (
	DoT = "dot"
	DoH = "doh"
	DoQ = "doq"
)

const (
	maxMsg      = 65535
	dialTimeout = 2500 * time.Millisecond
	askTimeout  = 5 * time.Second
)

// Server: an encrypted forwarder.
type Server struct {
	Listen string   `json:"listen,omitempty"` // local port, e.g. 127.0.0.1:5310
	Name   string   `json:"name"`
	Proto  string   `json:"proto"` // doq (doh and dot only for Probe)
	Addrs  []string `json:"addrs"` // IP:port
	Host   string   `json:"host"`  // name in the certificate; empty = not verified (dot only)
	Path   string   `json:"path,omitempty"`
}

// client: the open connections to a forwarder.
type client struct {
	s     Server
	roots *x509.CertPool // nil = system authorities
	http  *http.Client

	mu   sync.Mutex
	good int // last address that answered
	conn *quic.Conn
}

func newClient(s Server, roots *x509.CertPool) *client {
	c := &client{s: s, roots: roots}
	if s.Proto == DoH {
		tr := &http.Transport{
			TLSClientConfig: c.tls("h2", "http/1.1"), ForceAttemptHTTP2: true,
			MaxIdleConnsPerHost: 4, MaxConnsPerHost: 8, IdleConnTimeout: 60 * time.Second,
			TLSHandshakeTimeout: dialTimeout,
			DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
				var conn net.Conn
				err := c.each(ctx, func(ctx context.Context, addr string) (err error) {
					var d net.Dialer
					conn, err = d.DialContext(ctx, network, addr)
					return err
				})
				return conn, err
			},
		}
		// a dead connection (network changed) is found out in a few seconds
		if h2, err := http2.ConfigureTransports(tr); err == nil {
			h2.ReadIdleTimeout, h2.PingTimeout = 10*time.Second, 3*time.Second
		}
		c.http = &http.Client{Transport: tr, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	}
	return c
}

func (c *client) tls(alpn ...string) *tls.Config {
	return &tls.Config{ServerName: c.s.Host, RootCAs: c.roots, NextProtos: alpn, MinVersion: tls.VersionTLS12}
}

// each tries the addresses starting from the last one that worked.
func (c *client) each(ctx context.Context, f func(context.Context, string) error) error {
	c.mu.Lock()
	first := c.good
	c.mu.Unlock()
	err := errors.New("no address")
	for i := range c.s.Addrs {
		n := (first + i) % len(c.s.Addrs)
		actx, cancel := context.WithTimeout(ctx, dialTimeout)
		err = f(actx, c.s.Addrs[n])
		cancel()
		if err == nil {
			c.mu.Lock()
			c.good = n
			c.mu.Unlock()
			return nil
		}
		if ctx.Err() != nil {
			break
		}
	}
	return err
}

func (c *client) close() {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.conn != nil {
		c.conn.CloseWithError(0, "")
		c.conn = nil
	}
	if c.http != nil {
		c.http.CloseIdleConnections()
	}
}

// ask sends the question and returns the answer with the same ID.
func (c *client) ask(ctx context.Context, q []byte) ([]byte, error) {
	if len(q) < 12 {
		return nil, errors.New("query too short")
	}
	ctx, cancel := context.WithTimeout(ctx, askTimeout)
	defer cancel()
	// ID set to zero: mandatory in DoQ (RFC 9250), recommended in DoH (RFC 8484)
	out := append([]byte(nil), q...)
	out[0], out[1] = 0, 0
	var a []byte
	var err error
	for range 2 { // a reused connection may already be closed: retry once
		switch c.s.Proto {
		case DoH:
			a, err = c.askDoH(ctx, out)
		case DoQ:
			a, err = c.askDoQ(ctx, out)
		case DoT:
			a, err = c.askDoT(ctx, out)
		default:
			return nil, fmt.Errorf("unknown protocol %q", c.s.Proto)
		}
		var cert *tls.CertificateVerificationError
		if err == nil || ctx.Err() != nil || errors.As(err, &cert) {
			break
		}
	}
	if err != nil {
		return nil, err
	}
	if len(a) < 12 || a[2]&0x80 == 0 {
		return nil, errors.New("invalid answer")
	}
	a[0], a[1] = q[0], q[1]
	return a, nil
}

func (c *client) askDoH(ctx context.Context, q []byte) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://"+c.s.Host+c.s.Path, bytes.NewReader(q))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/dns-message")
	req.Header.Set("Accept", "application/dns-message")
	req.Header.Set("User-Agent", "") // nothing to say about who we are
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, maxMsg+1))
	if err == nil && len(b) > maxMsg {
		err = errors.New("answer too large")
	}
	return b, err
}

// quic: the open DoQ connection, or a new one.
func (c *client) quic(ctx context.Context) (*quic.Conn, error) {
	c.mu.Lock()
	if c.conn != nil && c.conn.Context().Err() == nil {
		defer c.mu.Unlock()
		return c.conn, nil
	}
	c.mu.Unlock()
	var conn *quic.Conn
	err := c.each(ctx, func(ctx context.Context, addr string) (err error) {
		conn, err = quic.DialAddr(ctx, addr, c.tls("doq"), &quic.Config{HandshakeIdleTimeout: dialTimeout, MaxIdleTimeout: 30 * time.Second})
		return err
	})
	if err != nil {
		return nil, err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.conn != nil && c.conn.Context().Err() == nil { // two questions at the same time: one is enough
		conn.CloseWithError(0, "")
		return c.conn, nil
	}
	c.conn = conn
	return conn, nil
}

func (c *client) askDoQ(ctx context.Context, q []byte) (a []byte, err error) {
	conn, err := c.quic(ctx)
	if err != nil {
		return nil, err
	}
	defer func() {
		// no answer: the connection is no longer good
		if err != nil {
			c.mu.Lock()
			if c.conn == conn {
				c.conn = nil
			}
			c.mu.Unlock()
			conn.CloseWithError(0, "")
		}
	}()
	// half the time, so there is room to retry with a new connection
	ctx, cancel := context.WithTimeout(ctx, askTimeout/2)
	defer cancel()
	st, err := conn.OpenStreamSync(ctx)
	if err != nil {
		return nil, err
	}
	defer st.CancelRead(0)
	dl, _ := ctx.Deadline()
	st.SetDeadline(dl)
	if err = writeMsg(st, q); err != nil {
		return nil, err
	}
	st.Close() // end of the question (RFC 9250, 4.2)
	return readMsg(st)
}

// askDoT: one connection per question, used only by Probe.
func (c *client) askDoT(ctx context.Context, q []byte) (a []byte, err error) {
	var conn *tls.Conn
	err = c.each(ctx, func(ctx context.Context, addr string) error {
		var d net.Dialer
		raw, err := d.DialContext(ctx, "tcp", addr)
		if err != nil {
			return err
		}
		cfg := c.tls()
		cfg.InsecureSkipVerify = c.s.Host == ""
		conn = tls.Client(raw, cfg)
		if err := conn.HandshakeContext(ctx); err != nil {
			raw.Close()
			return err
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	dl, _ := ctx.Deadline()
	conn.SetDeadline(dl)
	if err := writeMsg(conn, q); err != nil {
		return nil, err
	}
	return readMsg(conn)
}

func writeMsg(w io.Writer, m []byte) error {
	b := make([]byte, 2, len(m)+2)
	binary.BigEndian.PutUint16(b, uint16(len(m)))
	_, err := w.Write(append(b, m...))
	return err
}

func readMsg(r io.Reader) ([]byte, error) {
	var l [2]byte
	if _, err := io.ReadFull(r, l[:]); err != nil {
		return nil, err
	}
	b := make([]byte, binary.BigEndian.Uint16(l[:]))
	_, err := io.ReadFull(r, b)
	return b, err
}

// Probe tries every address of the forwarder with a real question: it is used before
// saving it, because a wrong TLS name would stop resolution.
func Probe(ctx context.Context, s Server) error { return probe(ctx, s, nil) }

func probe(ctx context.Context, s Server, roots *x509.CertPool) error {
	if len(s.Addrs) == 0 {
		return errors.New("no address")
	}
	// example.com A, recursive
	q := []byte("\x00\x01\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07example\x03com\x00\x00\x01\x00\x01")
	errs := make(chan error, len(s.Addrs))
	for _, a := range s.Addrs {
		one := s
		one.Addrs = []string{a}
		go func() {
			c := newClient(one, roots)
			defer c.close()
			r, err := c.ask(ctx, q)
			if err == nil && r[3]&0x0f != 0 {
				err = fmt.Errorf("rcode %d", r[3]&0x0f)
			}
			errs <- err
		}()
	}
	// one good address is enough (a network without IPv6 must not prevent
	// saving), but a wrong certificate is never accepted
	var bad, first error
	ok := false
	for range s.Addrs {
		err := <-errs
		var cert *tls.CertificateVerificationError
		switch {
		case err == nil:
			ok = true
		case errors.As(err, &cert):
			bad = Reason(err)
		case first == nil:
			first = Reason(err)
		}
	}
	switch {
	case bad != nil:
		return bad
	case ok:
		return nil
	}
	return first
}

// Reason: the error in plain words.
func Reason(err error) error {
	var host x509.HostnameError
	var ca x509.UnknownAuthorityError
	var inv x509.CertificateInvalidError
	switch {
	case errors.As(err, &host):
		return fmt.Errorf("the certificate does not belong to %s", host.Host)
	case errors.As(err, &ca):
		return errors.New("certificate from an unknown authority")
	case errors.As(err, &inv):
		return errors.New("expired or invalid certificate")
	case errors.Is(err, context.DeadlineExceeded):
		return errors.New("no answer")
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return errors.New("no answer")
	}
	return err
}
