// encrypted: tests DoT, DoH, DoQ, DoH3 and DNSCrypt against nodusDNS (separate module,
// so the clients are not among the app dependencies).
//
//	cd test/encrypted && go run . -ca /tmp/nodusdns-test/tls/fullchain.pem -name dns.test \
//	    -dot 127.0.0.1:8853 -doh https://127.0.0.1:8443/dns-query \
//	    -doq 127.0.0.1:8853 -doh3 https://127.0.0.1:8443/dns-query \
//	    -panel https://127.0.0.1:8454/dns-query
//
// Exits with 1 if a test fails. The certificate is checked (-ca, -name).
package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
)

func query(name string, id uint16) []byte {
	var b bytes.Buffer
	binary.Write(&b, binary.BigEndian, [6]uint16{id, 0x0100, 1, 0, 0, 0})
	for _, l := range strings.Split(strings.TrimSuffix(name, "."), ".") {
		b.WriteByte(byte(len(l)))
		b.WriteString(l)
	}
	b.Write([]byte{0, 0, 1, 0, 1})
	return b.Bytes()
}

// outcome: "NOERROR, 2 answers"
func check(msg []byte) (string, error) {
	if len(msg) < 12 {
		return "", errors.New("answer too short")
	}
	rc := msg[3] & 0x0f
	an := binary.BigEndian.Uint16(msg[6:8])
	names := map[byte]string{0: "NOERROR", 2: "SERVFAIL", 3: "NXDOMAIN", 5: "REFUSED"}
	s := fmt.Sprintf("%s, %d answers", names[rc], an)
	if rc != 0 || an == 0 {
		return s, errors.New(s)
	}
	return s, nil
}

func dot(addr string, tc *tls.Config, q []byte) ([]byte, error) {
	c, err := tls.DialWithDialer(&net.Dialer{Timeout: 5 * time.Second}, "tcp", addr, tc)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(5 * time.Second))
	c.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(q))), q...))
	var n uint16
	if err := binary.Read(c, binary.BigEndian, &n); err != nil {
		return nil, err
	}
	m := make([]byte, n)
	_, err = io.ReadFull(c, m)
	return m, err
}

func doq(addr string, tc *tls.Config, q []byte) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	t := tc.Clone()
	t.NextProtos = []string{"doq"}
	conn, err := quic.DialAddr(ctx, addr, t, nil)
	if err != nil {
		return nil, err
	}
	defer conn.CloseWithError(0, "")
	st, err := conn.OpenStreamSync(ctx)
	if err != nil {
		return nil, err
	}
	q = append([]byte(nil), q...)
	q[0], q[1] = 0, 0 // RFC 9250: ID 0
	st.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(q))), q...))
	st.Close()
	st.SetReadDeadline(time.Now().Add(5 * time.Second))
	var n uint16
	if err := binary.Read(st, binary.BigEndian, &n); err != nil {
		return nil, err
	}
	m := make([]byte, n)
	_, err = io.ReadFull(st, m)
	return m, err
}

func doh(rt http.RoundTripper, url string, q []byte) ([]byte, error) {
	cl := &http.Client{Transport: rt, Timeout: 5 * time.Second}
	q = append([]byte(nil), q...)
	q[0], q[1] = 0, 0
	resp, err := cl.Get(url + "?dns=" + base64.RawURLEncoding.EncodeToString(q))
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	return io.ReadAll(io.LimitReader(resp.Body, 65535))
}

func main() {
	ca := flag.String("ca", "", "CA certificate (or self-signed) to accept")
	name := flag.String("name", "", "name in the certificate")
	qname := flag.String("q", "example.com", "name to query")
	dotA := flag.String("dot", "", "DoT host:port")
	dohU := flag.String("doh", "", "dnsdist DoH URL")
	doqA := flag.String("doq", "", "DoQ host:port (udp)")
	doh3U := flag.String("doh3", "", "DoH3 URL (udp)")
	panel := flag.String("panel", "", "DoH URL through the nodusDNS page")
	crypt := flag.String("dnscrypt", "", "DNSCrypt sdns:// stamp")
	flag.Parse()
	tc := &tls.Config{ServerName: *name}
	if *ca != "" {
		pem, err := os.ReadFile(*ca)
		if err != nil {
			fmt.Println(err)
			os.Exit(2)
		}
		tc.RootCAs = x509.NewCertPool()
		tc.RootCAs.AppendCertsFromPEM(pem)
	}
	q := query(*qname, 0x1234)
	failed := false
	run := func(label, target string, f func() ([]byte, error)) {
		if target == "" {
			return
		}
		m, err := f()
		s := ""
		if err == nil {
			s, err = check(m)
		}
		if err != nil {
			failed = true
			fmt.Printf("KO  %-8s %s: %v\n", label, target, err)
			return
		}
		fmt.Printf("OK  %-8s %s: %s\n", label, target, s)
	}
	run("DoT", *dotA, func() ([]byte, error) { return dot(*dotA, tc, q) })
	run("DoH", *dohU, func() ([]byte, error) {
		return doh(&http.Transport{TLSClientConfig: tc.Clone(), ForceAttemptHTTP2: true}, *dohU, q)
	})
	run("DoQ", *doqA, func() ([]byte, error) { return doq(*doqA, tc, q) })
	run("DoH3", *doh3U, func() ([]byte, error) { return doh(&http3.Transport{TLSClientConfig: tc.Clone()}, *doh3U, q) })
	run("DNSCrypt", *crypt, func() ([]byte, error) { return dnscrypt(*crypt, q) })
	run("panel", *panel, func() ([]byte, error) {
		return doh(&http.Transport{TLSClientConfig: tc.Clone(), ForceAttemptHTTP2: true}, *panel, q)
	})
	if failed {
		os.Exit(1)
	}
}
