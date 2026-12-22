package main

// A minimal DNSCrypt client (version 2, X25519-XSalsa20Poly1305), to test
// keys, certificate and stamp of nodusDNS as dnscrypt-proxy would.

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"

	"golang.org/x/crypto/nacl/box"
	"golang.org/x/net/dns/dnsmessage"
)

func dnscrypt(stamp string, q []byte) ([]byte, error) {
	b, err := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(stamp, "sdns://"))
	if err != nil || len(b) < 10 || b[0] != 1 {
		return nil, errors.New("invalid stamp")
	}
	b = b[9:]
	var f [3][]byte // address, key, name
	for i := range f {
		if len(b) == 0 || len(b) <= int(b[0]) {
			return nil, errors.New("truncated stamp")
		}
		f[i], b = b[1:1+b[0]], b[1+b[0]:]
	}
	addr, pk, provider := string(f[0]), ed25519.PublicKey(f[1]), string(f[2])

	// certificates: plain TXT records, the most recent applies
	name, err := dnsmessage.NewName(provider + ".")
	if err != nil {
		return nil, err
	}
	m := dnsmessage.Message{Header: dnsmessage.Header{ID: 7, RecursionDesired: true},
		Questions: []dnsmessage.Question{{Name: name, Type: dnsmessage.TypeTXT, Class: dnsmessage.ClassINET}}}
	txtq, err := m.Pack()
	if err != nil {
		return nil, err
	}
	r, err := udp(addr, txtq)
	if err != nil {
		return nil, fmt.Errorf("certificate: %w", err)
	}
	var a dnsmessage.Message
	if err := a.Unpack(r); err != nil {
		return nil, err
	}
	var cert []byte
	now := uint32(time.Now().Unix())
	for _, rr := range a.Answers {
		t, ok := rr.Body.(*dnsmessage.TXTResource)
		if !ok {
			continue
		}
		c := []byte(strings.Join(t.TXT, ""))
		if len(c) != 124 || string(c[:8]) != "DNSC\x00\x01\x00\x00" || !ed25519.Verify(pk, c[72:], c[8:72]) {
			return nil, errors.New("invalid certificate or wrong signature")
		}
		if be := binary.BigEndian.Uint32; now < be(c[116:]) || now > be(c[120:]) || cert != nil && be(c[112:]) <= be(cert[112:]) {
			continue
		}
		cert = c
	}
	if cert == nil {
		return nil, errors.New("no valid certificate")
	}

	pub, priv, err := box.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	srv := [32]byte(cert[72:104])
	var nonce [24]byte
	rand.Read(nonce[:12])
	pad := append(append([]byte(nil), q...), 0x80)
	for len(pad)%64 != 0 || len(pad) < 256 {
		pad = append(pad, 0)
	}
	out := append(append(append([]byte(nil), cert[104:112]...), pub[:]...), nonce[:12]...)
	r, err = udp(addr, box.Seal(out, pad, &nonce, &srv, priv))
	if err != nil {
		return nil, err
	}
	if len(r) < 32 || string(r[:8]) != "r6fnvWj8" || !bytes.Equal(r[8:20], nonce[:12]) {
		return nil, errors.New("answer not encrypted")
	}
	plain, ok := box.Open(nil, r[32:], (*[24]byte)(r[8:32]), &srv, priv)
	if !ok {
		return nil, errors.New("answer cannot be decrypted")
	}
	if i := bytes.LastIndexByte(plain, 0x80); i > 0 {
		plain = plain[:i]
	}
	return plain, nil
}

func udp(addr string, q []byte) ([]byte, error) {
	c, err := net.DialTimeout("udp", addr, 3*time.Second)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := c.Write(q); err != nil {
		return nil, err
	}
	b := make([]byte, 4096)
	n, err := c.Read(b)
	return b[:n], err
}
