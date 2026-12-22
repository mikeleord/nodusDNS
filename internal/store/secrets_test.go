package store

import (
	"bytes"
	"strings"
	"testing"

	"nodusdns/internal/secret"
)

func raw(t *testing.T, s *Store, q string, args ...any) string {
	t.Helper()
	var v string
	if err := s.db.QueryRow(q, args...).Scan(&v); err != nil {
		t.Fatal(err)
	}
	return v
}

// From a version without encryption: the migration encrypts everything, it reads as
// before, it can be redone; with another key the credentials cannot be read.
func TestSecretsMigration(t *testing.T) {
	s, _ := open(t, nil)
	// as it was before: everything in plain text
	s.SetSetting("crowdsec_key", "bouncer-key")
	s.SetSetting("crowdsec_machine_pass", "machine-password")
	s.SetSetting("server_name", "dns.home.example")
	id1, _ := s.AddUser(User{Username: "alice", Pass: "x", Role: RoleAdmin})
	id2, _ := s.AddUser(User{Username: "visitor", Pass: "x", Role: RoleViewer})
	s.SetTOTP(id1, "TOTPALICE", 0, nil)
	s.SetTOTP(id2, "TOTPVISITOR", 0, nil)
	if v := raw(t, s, `SELECT totp FROM users WHERE id=?`, id1); v != "TOTPALICE" {
		t.Fatalf("before the migration: %q", v)
	}

	box, _ := secret.New(bytes.Repeat([]byte{7}, 32))
	s.UseSecrets(box)
	if n, err := s.PlainSecrets(); err != nil || n != 4 {
		t.Fatalf("plain text: %d %v", n, err)
	}
	// before the migration everything can still be read
	if s.Setting("crowdsec_key", "") != "bouncer-key" {
		t.Error("plain-text value not read")
	}
	if n, err := s.SealSecrets(); err != nil || n != 4 {
		t.Fatalf("SealSecrets: %d %v", n, err)
	}
	if n, _ := s.SealSecrets(); n != 0 {
		t.Errorf("redone: %d encrypted again", n)
	}
	if n, _ := s.PlainSecrets(); n != 0 {
		t.Errorf("after the migration %d in plain text", n)
	}
	for _, q := range []string{`SELECT value FROM settings WHERE key='crowdsec_key'`, `SELECT value FROM settings WHERE key='crowdsec_machine_pass'`,
		`SELECT totp FROM users WHERE username='alice'`, `SELECT totp FROM users WHERE username='visitor'`} {
		if v := raw(t, s, q); !secret.Sealed(v) || strings.Contains(v, "bouncer") || strings.Contains(v, "TOTP") {
			t.Errorf("%s: %q", q, v)
		}
	}
	if v := raw(t, s, `SELECT value FROM settings WHERE key='server_name'`); v != "dns.home.example" {
		t.Errorf("a normal setting changed: %q", v)
	}
	// it reads as before
	if s.Setting("crowdsec_key", "") != "bouncer-key" || s.Setting("crowdsec_machine_pass", "") != "machine-password" {
		t.Error("CrowdSec credentials not read")
	}
	if u, _ := s.UserByName("alice"); u.TOTP != "TOTPALICE" {
		t.Errorf("TOTP: %q", u.TOTP)
	}
	if us, _ := s.Users(); len(us) != 2 || us[0].TOTP != "TOTPALICE" || us[1].TOTP != "TOTPVISITOR" {
		t.Errorf("Users: %+v", us)
	}
	// the new writes are encrypted
	s.SetSetting("crowdsec_key", " new ")
	if v := raw(t, s, `SELECT value FROM settings WHERE key='crowdsec_key'`); !secret.Sealed(v) || s.Setting("crowdsec_key", "") != "new" {
		t.Errorf("new write: %q", v)
	}
	s.SetSetting("crowdsec_key", "")
	if v := raw(t, s, `SELECT value FROM settings WHERE key='crowdsec_key'`); v != "" {
		t.Errorf("removing the key must leave it empty: %q", v)
	}
	// a secret copied onto another user does not open
	s.db.Exec(`UPDATE users SET totp=(SELECT totp FROM users WHERE id=?) WHERE id=?`, id1, id2)
	if u, _ := s.UserByID(id2); u.TOTP == "TOTPALICE" || u.TOTP == "" {
		t.Errorf("secret moved between users: %q", u.TOTP)
	}

	// another key (backup without secrets restored elsewhere)
	other, _ := secret.New(bytes.Repeat([]byte{8}, 32))
	s.UseSecrets(other)
	if v := s.Setting("crowdsec_machine_pass", "empty"); v != "empty" {
		t.Errorf("with another key: %q", v)
	}
	if u, _ := s.UserByName("alice"); u.TOTP == "" || u.TOTP == "TOTPALICE" {
		t.Errorf("with another key the verification must stay on and unreadable: %q", u.TOTP)
	}
	// without key (emergency commands): removing the verification works
	s.sec = nil
	if err := s.SetTOTP(id1, "", 0, nil); err != nil {
		t.Fatal(err)
	}
	if u, _ := s.UserByName("alice"); u.TOTP != "" {
		t.Errorf("verification not removed: %q", u.TOTP)
	}
	if v := s.Setting("crowdsec_machine_pass", ""); v != "" {
		t.Errorf("without a key an encrypted value must not come out: %q", v)
	}
}
