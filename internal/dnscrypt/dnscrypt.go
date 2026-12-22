// Package dnscrypt: the DNSCrypt keys for dnsdist.
//
// A fixed key (provider.key, Ed25519) signs short-lived pairs
// (X25519) that the app changes by itself. In <data_dir>/dnscrypt:
//
//	provider.key      the fixed key: it never leaves this place
//	provider          the service name, for dnsdist
//	1.cert 1.key      the pair in use
//	2.cert 2.key      the previous pair, still valid: whoever is using it
//	                  does not notice the change
//
// tls-reload.sh (root) copies everything but the fixed key next to the
// TLS certificate and makes dnsdist reread the pairs, without restarting.
// Format: https://dnscrypt.info/protocol (certificate, X25519-XSalsa20).
package dnscrypt

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io/fs"
	"log"
	"os"
	"path/filepath"
	"time"
)

// Provider: the service name. The apps read it from the stamp.
const Provider = "2.dnscrypt-cert.nodusdns"

const (
	validity = 60 * 24 * time.Hour // lifetime of a pair
	rotate   = 20 * 24 * time.Hour // how often it changes
	certLen  = 124
)

// Manager keeps the keys in <data_dir>/dnscrypt.
type Manager struct {
	Dir    string
	Reload string // file to touch to start tls-reload.sh
	now    func() time.Time
}

func New(dataDir string) *Manager {
	return &Manager{Dir: filepath.Join(dataDir, "dnscrypt"), Reload: filepath.Join(dataDir, "tls", "reload"), now: time.Now}
}

func (m *Manager) path(n string) string { return filepath.Join(m.Dir, n) }

// Ensure creates the missing keys and changes the pair when it is time.
// changed = true if the files changed (dnsdist must reread them).
func (m *Manager) Ensure() (changed bool, err error) {
	if err := os.MkdirAll(m.Dir, 0o700); err != nil {
		return false, err
	}
	prov, err := m.provider()
	if err != nil {
		return false, err
	}
	if err := write(m.path("provider"), []byte(Provider+"\n")); err != nil {
		return false, err
	}
	now := m.now()
	cur, err := m.read("1", prov)
	if err == nil && now.Before(cur.start.Add(rotate)) && !cur.start.After(now.Add(time.Hour)) {
		if _, err := m.read("2", prov); err == nil {
			return false, nil
		}
	}
	// the pair in use becomes the previous one; the first time two are made
	if err == nil && now.Before(cur.end) {
		for _, x := range []string{"key", "cert"} {
			b, err := os.ReadFile(m.path("1." + x))
			if err != nil {
				return false, err
			}
			if err := write(m.path("2."+x), b); err != nil {
				return false, err
			}
		}
	} else if err := m.pair("2", prov, now, uint32(now.Unix())-1); err != nil {
		return false, err
	}
	return true, m.pair("1", prov, now, uint32(now.Unix()))
}

// Run changes the pairs when it is time, as long as on() says DNSCrypt is on.
func (m *Manager) Run(ctx context.Context, on func() bool) {
	for {
		if on() {
			changed, err := m.Ensure()
			if err == nil && changed {
				log.Print("dnscrypt: new keys")
				err = os.WriteFile(m.Reload, []byte(m.now().Format(time.RFC3339)+"\n"), 0o600)
			}
			if err != nil {
				log.Printf("dnscrypt: %v", err)
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(time.Hour):
		}
	}
}

// PublicKey: the fixed public key, for the stamp.
func (m *Manager) PublicKey() (ed25519.PublicKey, error) {
	b, err := os.ReadFile(m.path("provider.key"))
	if err != nil {
		return nil, err
	}
	if len(b) != ed25519.SeedSize {
		return nil, errors.New("invalid provider.key")
	}
	return ed25519.NewKeyFromSeed(b).Public().(ed25519.PublicKey), nil
}

// Stamp: the sdns:// address (DNSSEC, no logging). addr = IP or IP:port.
func (m *Manager) Stamp(addr string) (string, error) {
	pk, err := m.PublicKey()
	if err != nil {
		return "", err
	}
	b := []byte{1, 3, 0, 0, 0, 0, 0, 0, 0}
	for _, f := range [][]byte{[]byte(addr), pk, []byte(Provider)} {
		b = append(append(b, byte(len(f))), f...)
	}
	return "sdns://" + base64.RawURLEncoding.EncodeToString(b), nil
}

func (m *Manager) provider() (ed25519.PrivateKey, error) {
	b, err := os.ReadFile(m.path("provider.key"))
	if errors.Is(err, fs.ErrNotExist) {
		b = make([]byte, ed25519.SeedSize)
		rand.Read(b)
		if err := write(m.path("provider.key"), b); err != nil {
			return nil, err
		}
	} else if err != nil {
		return nil, err
	}
	if len(b) != ed25519.SeedSize {
		return nil, errors.New("invalid provider.key")
	}
	return ed25519.NewKeyFromSeed(b), nil
}

// pair creates a pair and its signed certificate.
func (m *Manager) pair(name string, prov ed25519.PrivateKey, now time.Time, serial uint32) error {
	k, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	pub := k.PublicKey().Bytes()
	signed := append([]byte{}, pub...)
	signed = append(signed, pub[:8]...) // client magic
	signed = binary.BigEndian.AppendUint32(signed, serial)
	signed = binary.BigEndian.AppendUint32(signed, uint32(now.Add(-time.Hour).Unix())) // clocks a bit behind
	signed = binary.BigEndian.AppendUint32(signed, uint32(now.Add(validity).Unix()))
	cert := append([]byte("DNSC\x00\x01\x00\x00"), ed25519.Sign(prov, signed)...)
	cert = append(cert, signed...)
	if err := write(m.path(name+".key"), k.Bytes()); err != nil {
		return err
	}
	return write(m.path(name+".cert"), cert)
}

type info struct{ start, end time.Time }

// read checks a pair: signature, right key, dates.
func (m *Manager) read(name string, prov ed25519.PrivateKey) (info, error) {
	c, err := os.ReadFile(m.path(name + ".cert"))
	if err != nil {
		return info{}, err
	}
	kb, err := os.ReadFile(m.path(name + ".key"))
	if err != nil {
		return info{}, err
	}
	k, err := ecdh.X25519().NewPrivateKey(kb)
	if err != nil {
		return info{}, err
	}
	if len(c) != certLen || !bytes.Equal(c[72:104], k.PublicKey().Bytes()) || !ed25519.Verify(prov.Public().(ed25519.PublicKey), c[72:], c[8:72]) {
		return info{}, fmt.Errorf("invalid %s.cert", name)
	}
	t := func(b []byte) time.Time { return time.Unix(int64(binary.BigEndian.Uint32(b)), 0) }
	return info{t(c[116:]).Add(time.Hour), t(c[120:])}, nil
}

func write(path string, b []byte) error {
	if old, err := os.ReadFile(path); err == nil && bytes.Equal(old, b) {
		return nil
	}
	if err := os.WriteFile(path+".tmp", b, 0o600); err != nil {
		return err
	}
	return os.Rename(path+".tmp", path)
}
