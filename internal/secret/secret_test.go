package secret

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSealOpen(t *testing.T) {
	b, err := New(bytes.Repeat([]byte{1}, keySize))
	if err != nil {
		t.Fatal(err)
	}
	enc, err := b.Seal("settings.crowdsec_key", "secret-key")
	if err != nil || !Sealed(enc) || strings.Contains(enc, "secret-key") {
		t.Fatalf("Seal: %q %v", enc, err)
	}
	if enc2, _ := b.Seal("settings.crowdsec_key", "secret-key"); enc2 == enc {
		t.Error("two identical encryptions: the nonce does not change")
	}
	if again, _ := b.Seal("settings.crowdsec_key", enc); again != enc {
		t.Error("an already encrypted value must not be encrypted again")
	}
	if v, err := b.Open("settings.crowdsec_key", enc); err != nil || v != "secret-key" {
		t.Errorf("Open: %q %v", v, err)
	}
	if _, err := b.Open("settings.crowdsec_machine_pass", enc); err != ErrOpen {
		t.Errorf("opened with another field: %v", err)
	}
	other, _ := New(bytes.Repeat([]byte{2}, keySize))
	if _, err := other.Open("settings.crowdsec_key", enc); err != ErrOpen {
		t.Errorf("opened with another key: %v", err)
	}
	for _, bad := range []string{"enc1:", "enc1:!!!", "enc1:AAAA"} {
		if _, err := b.Open("x", bad); err != ErrOpen {
			t.Errorf("%q: %v", bad, err)
		}
	}
	// empty and plain text (earlier version) pass as they were
	if v, _ := b.Seal("x", ""); v != "" {
		t.Errorf("empty encrypted: %q", v)
	}
	if v, err := b.Open("x", "plain-text"); err != nil || v != "plain-text" {
		t.Errorf("plain text: %q %v", v, err)
	}
}

func TestLoad(t *testing.T) {
	p := filepath.Join(t.TempDir(), "keys", "db.key")
	b1, err := Load(p)
	if err != nil {
		t.Fatal(err)
	}
	st, err := os.Stat(p)
	if err != nil || st.Mode().Perm() != 0o600 || st.Size() != keySize {
		t.Fatalf("key file: %v %v", st, err)
	}
	if d, _ := os.Stat(filepath.Dir(p)); d.Mode().Perm() != 0o700 {
		t.Errorf("folder: %v", d.Mode().Perm())
	}
	enc, _ := b1.Seal("f", "v")
	b2, err := Load(p) // the same key at the second start
	if err != nil {
		t.Fatal(err)
	}
	if v, err := b2.Open("f", enc); err != nil || v != "v" {
		t.Errorf("key changed at the second start: %v", err)
	}
	// damaged: error, never a new key in its place
	os.WriteFile(p, []byte("short"), 0o600)
	if _, err := Load(p); err == nil {
		t.Error("damaged key accepted")
	}
	if b, _ := os.ReadFile(p); string(b) != "short" {
		t.Error("the damaged key was replaced")
	}
}
