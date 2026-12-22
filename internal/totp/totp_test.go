package totp

import (
	"strings"
	"testing"
	"time"
)

// RFC 6238 vectors (SHA-1), last 6 digits.
func TestRFC6238(t *testing.T) {
	secret := b32.EncodeToString([]byte("12345678901234567890"))
	for sec, want := range map[int64]string{59: "287082", 1111111109: "081804", 1111111111: "050471", 1234567890: "005924", 2000000000: "279037", 20000000000: "353130"} {
		if got := Code(secret, time.Unix(sec, 0)); got != want {
			t.Errorf("%d: %s, want %s", sec, got, want)
		}
	}
}

func TestCheck(t *testing.T) {
	s, err := NewSecret()
	if err != nil || len(s) != 32 {
		t.Fatal(s, err)
	}
	now := time.Unix(1800000000, 0)
	c := Code(s, now)
	step, ok := Check(s, c[:3]+" "+c[3:], now, 0)
	if !ok {
		t.Fatal("right code refused")
	}
	if _, ok := Check(s, c, now, step); ok {
		t.Error("same code accepted twice")
	}
	for d, want := range map[time.Duration]bool{-30 * time.Second: true, 30 * time.Second: true, -90 * time.Second: false, 90 * time.Second: false} {
		if _, ok := Check(s, Code(s, now.Add(d)), now, 0); ok != want {
			t.Errorf("code of %v: %v", d, ok)
		}
	}
	for _, bad := range []string{"", "12345", "1234567", "abcdef"} {
		if _, ok := Check(s, bad, now, 0); ok {
			t.Errorf("accepted %q", bad)
		}
	}
	if _, ok := Check("", Code("", now), now, 0); ok {
		t.Error("empty key accepted")
	}
}

func TestRecovery(t *testing.T) {
	codes, hashes, err := NewRecovery()
	if err != nil || len(codes) != RecoveryCount {
		t.Fatal(codes, err)
	}
	if HashRecovery(" "+strings.ToUpper(strings.ReplaceAll(codes[0], "-", " "))) != hashes[0] {
		t.Error("capitals and spaces must be ignored")
	}
	if len(codes[0]) != 11 || hashes[0] == hashes[1] {
		t.Error(codes)
	}
}
