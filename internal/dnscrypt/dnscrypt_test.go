package dnscrypt

import (
	"bytes"
	"encoding/base64"
	"os"
	"strings"
	"testing"
	"time"
)

func TestRotation(t *testing.T) {
	m := New(t.TempDir())
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	m.now = func() time.Time { return now }
	get := func(n string) []byte { b, _ := os.ReadFile(m.path(n)); return b }
	if ch, err := m.Ensure(); err != nil || !ch {
		t.Fatal(ch, err)
	}
	if len(get("1.cert")) != certLen || len(get("1.key")) != 32 || len(get("2.cert")) != certLen || strings.TrimSpace(string(get("provider"))) != Provider {
		t.Fatal("missing files")
	}
	first, pk := get("1.cert"), get("provider.key")
	now = now.Add(rotate - time.Hour)
	if ch, err := m.Ensure(); err != nil || ch {
		t.Fatal("change too early", err)
	}
	now = now.Add(2 * time.Hour)
	if ch, err := m.Ensure(); err != nil || !ch {
		t.Fatal("no change", err)
	}
	if !bytes.Equal(get("2.cert"), first) || bytes.Equal(get("1.cert"), first) || !bytes.Equal(get("provider.key"), pk) {
		t.Error("the pair in use did not become the previous one")
	}
	prov, _ := m.provider()
	if i, err := m.read("2", prov); err != nil || !now.Add(rotate).Before(i.end) {
		t.Errorf("the previous pair expires before the next change: %v %v", i, err)
	}
	// server off for months: two new pairs
	now = now.Add(365 * 24 * time.Hour)
	if ch, err := m.Ensure(); err != nil || !ch {
		t.Fatal(ch, err)
	}
	if i, err := m.read("2", prov); err != nil || now.After(i.end) {
		t.Errorf("expired pair: %v %v", i, err)
	}
	// damaged file: it is made again
	os.WriteFile(m.path("1.cert"), []byte("x"), 0o600)
	if ch, err := m.Ensure(); err != nil || !ch {
		t.Error("damaged certificate kept", err)
	}
}

func TestStamp(t *testing.T) {
	m := New(t.TempDir())
	if _, err := m.Stamp("10.0.0.1:5443"); err == nil {
		t.Error("stamp without keys")
	}
	m.Ensure()
	s, err := m.Stamp("10.0.0.1:5443")
	if err != nil {
		t.Fatal(err)
	}
	b, err := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(s, "sdns://"))
	if err != nil || b[0] != 1 || string(b[10:23]) != "10.0.0.1:5443" || b[23] != 32 || !strings.HasSuffix(string(b), Provider) {
		t.Errorf("%s %v", s, err)
	}
}
