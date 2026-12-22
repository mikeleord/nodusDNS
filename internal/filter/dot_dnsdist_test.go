package filter

// DoT with the real dnsdist: several queries in parallel on the same connection.

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// dotLab: dnsdist with DoT on at 127.0.0.1 and a fake certificate.
func dotLab(t *testing.T) (lab *dnsdistLab, dot string) {
	dot = freePort(t)
	_, port, _ := net.SplitHostPort(dot)
	_, doq, _ := net.SplitHostPort(freePort(t))
	_, doh3, _ := net.SplitHostPort(freePort(t))
	lab = newDnsdistLabConf(t, func(*Manager, string) {}, func(dir string) string {
		cert, key := fakeCert(t, dir)
		return fmt.Sprintf("ndTLSAddr = \"127.0.0.1\"\nndTLSCert = %q\nndTLSKey = %q\nndDoTPort = %s\nndDoQPort = %s\nndDoH3Port = %s\nndDoHTLS = false\n",
			cert, key, port, doq, doh3)
	})
	return lab, dot
}

func fakeCert(t *testing.T, dir string) (cert, key string) {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "dns.test"},
		DNSNames: []string{"dns.test"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	kb, _ := x509.MarshalECPrivateKey(k)
	cert, key = filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem")
	os.WriteFile(cert, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600)
	os.WriteFile(key, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kb}), 0o600)
	return cert, key
}

// dotDial opens a DoT connection.
func dotDial(t *testing.T, addr string) *tls.Conn {
	c, err := tls.DialWithDialer(&net.Dialer{Timeout: 3 * time.Second}, "tcp", addr,
		&tls.Config{ServerName: "dns.test", InsecureSkipVerify: true})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func dotQuery(id uint16, name string) []byte {
	q := dnsmessage.Message{Header: dnsmessage.Header{ID: id, RecursionDesired: true},
		Questions: []dnsmessage.Question{{Name: dnsmessage.MustNewName(name + "."), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}}}
	b, _ := q.Pack()
	return append([]byte{byte(len(b) >> 8), byte(len(b))}, b...)
}

// dotRead reads an answer and returns its ID.
func dotRead(c net.Conn) (uint16, error) {
	c.SetReadDeadline(time.Now().Add(5 * time.Second))
	var l [2]byte
	if _, err := io.ReadFull(c, l[:]); err != nil {
		return 0, err
	}
	b := make([]byte, binary.BigEndian.Uint16(l[:]))
	if _, err := io.ReadFull(c, b); err != nil {
		return 0, err
	}
	return binary.BigEndian.Uint16(b), nil
}

func TestDoTParallel(t *testing.T) {
	lab, dot := dotLab(t)
	defer func() {
		if t.Failed() {
			b, _ := os.ReadFile(lab.log)
			t.Log(string(b))
		}
	}()
	// a slow query does not make the next one wait (maxInFlight)
	c := dotDial(t, dot)
	defer c.Close()
	if _, err := c.Write(append(dotQuery(1, "slow.example"), dotQuery(2, "public.example")...)); err != nil {
		t.Fatal(err)
	}
	if first, err := dotRead(c); err != nil || first != 2 {
		t.Errorf("first answer: id %d, %v; want 2 (the fast one)", first, err)
	}
	if second, err := dotRead(c); err != nil || second != 1 {
		t.Errorf("second answer: id %d, %v; want 1", second, err)
	}
}
