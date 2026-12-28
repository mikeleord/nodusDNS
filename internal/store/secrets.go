package store

// Credentials encrypted in the database: the settings in secretSettings and the
// two-step verification secret of each user. Passwords, recovery
// codes, API tokens and sessions are already saved as fingerprints.

import (
	"errors"
	"fmt"
	"log"
	"slices"
	"strconv"
	"sync"

	"nodusdns/internal/secret"
)

// secretSettings: the settings that are credentials.
var secretSettings = []string{"crowdsec_key", "crowdsec_machine_pass"}

func secretSetting(key string) bool { return slices.Contains(secretSettings, key) }

// Field names, additional data of the encryption: a value moved into another
// field, or into the secret of another user, does not decrypt.
func settingField(key string) string { return "settings." + key }
func totpField(id int64) string      { return "users.totp." + strconv.FormatInt(id, 10) }

type sealer struct {
	box    *secret.Box
	mu     sync.Mutex
	warned map[string]bool // one warning in the log per field, not at every reading
}

// UseSecrets makes the credentials encrypted with box. It must be called right after
// Open; without it, they are read and written in plain text (tests, emergency commands).
func (s *Store) UseSecrets(box *secret.Box) { s.sec = &sealer{box: box, warned: map[string]bool{}} }

func (s *Store) sealValue(field, v string) (string, error) {
	if s.sec == nil {
		return v, nil
	}
	return s.sec.box.Seal(field, v)
}

// openValue decrypts; ok = false if the value is encrypted and does not open (or if
// the key is missing). The first error per field goes into the log, without the value.
func (s *Store) openValue(field, v string) (string, bool) {
	if s.sec == nil {
		return v, !secret.Sealed(v)
	}
	plain, err := s.sec.box.Open(field, v)
	if err == nil {
		return plain, true
	}
	s.sec.mu.Lock()
	if !s.sec.warned[field] {
		s.sec.warned[field] = true
		log.Printf("credentials: %s: %v; it must be entered again", field, err)
	}
	s.sec.mu.Unlock()
	return "", false
}

// openTOTP decrypts the two-step verification secret. If it does not
// decrypt the encrypted value stays: the verification stays on but no code
// is right, until it is removed with the emergency command.
func (s *Store) openTOTP(u *User) {
	if u.TOTP == "" {
		return
	}
	if plain, ok := s.openValue(totpField(u.ID), u.TOTP); ok {
		u.TOTP = plain
	}
}

// PlainSecrets: how many credentials are still in plain text in the database.
func (s *Store) PlainSecrets() (int, error) {
	var n int
	for _, k := range secretSettings {
		var v string
		err := s.db.QueryRow(`SELECT value FROM settings WHERE key=?`, k).Scan(&v)
		if err == nil && v != "" && !secret.Sealed(v) {
			n++
		}
	}
	var u int
	err := s.db.QueryRow(`SELECT count(*) FROM users WHERE totp<>'' AND totp NOT LIKE 'enc1:%'`).Scan(&u)
	return n + u, err
}

// SealSecrets encrypts, in a single transaction, the credentials still in
// plain text. It can be redone: the ones already encrypted stay as they are.
func (s *Store) SealSecrets() (int, error) {
	if s.sec == nil {
		return 0, errors.New("the credentials key is missing")
	}
	tx, err := s.db.Begin()
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	n := 0
	for _, k := range secretSettings {
		var v string
		if err := tx.QueryRow(`SELECT value FROM settings WHERE key=?`, k).Scan(&v); err != nil || v == "" || secret.Sealed(v) {
			continue
		}
		enc, err := s.sec.box.Seal(settingField(k), v)
		if err != nil {
			return 0, err
		}
		if _, err := tx.Exec(`UPDATE settings SET value=? WHERE key=?`, enc, k); err != nil {
			return 0, err
		}
		n++
	}
	rows, err := tx.Query(`SELECT id, totp FROM users WHERE totp<>'' AND totp NOT LIKE 'enc1:%'`)
	if err != nil {
		return 0, err
	}
	type plain struct {
		id   int64
		totp string
	}
	var todo []plain
	for rows.Next() {
		var p plain
		if err := rows.Scan(&p.id, &p.totp); err != nil {
			rows.Close()
			return 0, err
		}
		todo = append(todo, p)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return 0, err
	}
	for _, p := range todo {
		enc, err := s.sec.box.Seal(totpField(p.id), p.totp)
		if err != nil {
			return 0, err
		}
		if _, err := tx.Exec(`UPDATE users SET totp=? WHERE id=?`, enc, p.id); err != nil {
			return 0, fmt.Errorf("user %d: %w", p.id, err)
		}
		n++
	}
	return n, tx.Commit()
}

func enrollField(id int64) string { return "users.enroll." + strconv.FormatInt(id, 10) }

// SealEnroll encrypts the two-step verification of a user not yet confirmed: the page
// carries it, so that a restart in the middle does not lose it. Without encryption it
// gives nothing: in plain text anyone could write it.
func (s *Store) SealEnroll(id int64, v string) (string, error) {
	if s.sec == nil {
		return "", nil
	}
	return s.sec.box.Seal(enrollField(id), v)
}

// OpenEnroll opens only what SealEnroll wrote for that user.
func (s *Store) OpenEnroll(id int64, v string) (string, bool) {
	if s.sec == nil || !secret.Sealed(v) {
		return "", false
	}
	plain, err := s.sec.box.Open(enrollField(id), v)
	return plain, err == nil
}
