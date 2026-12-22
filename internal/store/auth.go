package store

// Users and sessions of the web interface.

import (
	"errors"
	"slices"
	"strings"
	"time"
)

const authSchema = `
CREATE TABLE IF NOT EXISTS users(
  id INTEGER PRIMARY KEY,
  username TEXT NOT NULL UNIQUE COLLATE NOCASE,
  pass TEXT NOT NULL,
  role TEXT NOT NULL,
  created INTEGER NOT NULL,
  last_login INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS sessions(
  hash TEXT PRIMARY KEY,
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  created INTEGER NOT NULL,
  seen INTEGER NOT NULL
);`

// Roles.
const (
	RoleAdmin  = "admin"  // everything
	RoleViewer = "viewer" // read only
)

type User struct {
	ID        int64
	Username  string
	Pass      string // hash argon2id
	Role      string
	Created   time.Time
	LastLogin time.Time
	TOTP      string // key of the two-step verification, "" = off
	TOTPStep  int64  // last code used: each one is valid only once
	Recovery  string // hashes of the remaining recovery codes
}

// RecoveryLeft: how many recovery codes are left.
func (u User) RecoveryLeft() int { return len(strings.Fields(u.Recovery)) }

func (s *Store) migrateAuth() error {
	if _, err := s.db.Exec(authSchema + tokenSchema); err != nil {
		return err
	}
	s.db.Exec(`ALTER TABLE users ADD COLUMN totp TEXT NOT NULL DEFAULT ''`)
	s.db.Exec(`ALTER TABLE users ADD COLUMN totp_step INTEGER NOT NULL DEFAULT 0`)
	s.db.Exec(`ALTER TABLE users ADD COLUMN recovery TEXT NOT NULL DEFAULT ''`)
	return nil
}

func scanUser(row interface{ Scan(...any) error }) (User, error) {
	var u User
	var c, l int64
	err := row.Scan(&u.ID, &u.Username, &u.Pass, &u.Role, &c, &l, &u.TOTP, &u.TOTPStep, &u.Recovery)
	u.Created = time.Unix(c, 0)
	if l > 0 {
		u.LastLogin = time.Unix(l, 0)
	}
	return u, err
}

const userCols = `id,username,pass,role,created,last_login,totp,totp_step,recovery`

func (s *Store) Users() ([]User, error) {
	rows, err := s.db.Query(`SELECT ` + userCols + ` FROM users ORDER BY username`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []User
	for rows.Next() {
		u, err := scanUser(rows)
		if err != nil {
			return nil, err
		}
		s.openTOTP(&u)
		out = append(out, u)
	}
	return out, rows.Err()
}

func (s *Store) UserCount() int {
	var n int
	s.db.QueryRow(`SELECT count(*) FROM users`).Scan(&n)
	return n
}

func (s *Store) UserByName(name string) (User, bool) {
	u, err := scanUser(s.db.QueryRow(`SELECT `+userCols+` FROM users WHERE username=?`, name))
	if err != nil {
		return u, false
	}
	s.openTOTP(&u)
	return u, true
}

func (s *Store) UserByID(id int64) (User, bool) {
	u, err := scanUser(s.db.QueryRow(`SELECT `+userCols+` FROM users WHERE id=?`, id))
	if err != nil {
		return u, false
	}
	s.openTOTP(&u)
	return u, true
}

func (s *Store) AddUser(u User) (int64, error) {
	res, err := s.db.Exec(`INSERT INTO users(username,pass,role,created) VALUES(?,?,?,?)`,
		u.Username, u.Pass, u.Role, time.Now().Unix())
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

// UpdateUser changes the role (not the password).
func (s *Store) UpdateUser(id int64, role string) error {
	_, err := s.db.Exec(`UPDATE users SET role=? WHERE id=?`, role, id)
	return err
}

// SetPassword changes the password and closes all the sessions of the user.
func (s *Store) SetPassword(id int64, hash string) error {
	if _, err := s.db.Exec(`UPDATE users SET pass=? WHERE id=?`, hash, id); err != nil {
		return err
	}
	_, err := s.db.Exec(`DELETE FROM sessions WHERE user_id=?`, id)
	return err
}

// SetTOTP turns on (or with empty secret turns off) the two-step verification.
// It closes all the sessions of the user: the ones opened before did not go through it.
func (s *Store) SetTOTP(id int64, secret string, step int64, recovery []string) error {
	secret, err := s.sealValue(totpField(id), secret)
	if err != nil {
		return err
	}
	if _, err := s.db.Exec(`UPDATE users SET totp=?, totp_step=?, recovery=? WHERE id=?`, secret, step, strings.Join(recovery, " "), id); err != nil {
		return err
	}
	_, err = s.db.Exec(`DELETE FROM sessions WHERE user_id=?`, id)
	return err
}

// SetRecovery replaces the recovery codes.
func (s *Store) SetRecovery(id int64, hashes []string) error {
	_, err := s.db.Exec(`UPDATE users SET recovery=? WHERE id=?`, strings.Join(hashes, " "), id)
	return err
}

// UseTOTPStep marks a code as used; false if it already was.
func (s *Store) UseTOTPStep(id, step int64) bool {
	res, err := s.db.Exec(`UPDATE users SET totp_step=? WHERE id=? AND totp_step<?`, step, id, step)
	if err != nil {
		return false
	}
	n, _ := res.RowsAffected()
	return n == 1
}

// UseRecovery uses up a recovery code; false if it is not valid.
func (s *Store) UseRecovery(u User, hash string) bool {
	left := strings.Fields(u.Recovery)
	i := slices.Index(left, hash)
	if i < 0 {
		return false
	}
	res, err := s.db.Exec(`UPDATE users SET recovery=? WHERE id=? AND recovery=?`, strings.Join(slices.Delete(left, i, i+1), " "), u.ID, u.Recovery)
	if err != nil {
		return false
	}
	n, _ := res.RowsAffected()
	return n == 1
}

// DeleteUser: the last administrator cannot be removed.
func (s *Store) DeleteUser(id int64) error {
	u, ok := s.UserByID(id)
	if !ok {
		return nil
	}
	if u.Role == RoleAdmin && s.adminCount() <= 1 {
		return errors.New("it is the last administrator")
	}
	if _, err := s.db.Exec(`DELETE FROM sessions WHERE user_id=?`, id); err != nil {
		return err
	}
	_, err := s.db.Exec(`DELETE FROM users WHERE id=?`, id)
	return err
}

func (s *Store) adminCount() int {
	var n int
	s.db.QueryRow(`SELECT count(*) FROM users WHERE role=?`, RoleAdmin).Scan(&n)
	return n
}

// IsLastAdmin: the user is the only administrator left.
func (s *Store) IsLastAdmin(id int64) bool {
	u, ok := s.UserByID(id)
	return ok && u.Role == RoleAdmin && s.adminCount() <= 1
}

func (s *Store) TouchLogin(id int64) {
	s.db.Exec(`UPDATE users SET last_login=? WHERE id=?`, time.Now().Unix(), id)
}

// ---- sessions (the database holds only the token hash) ----

func (s *Store) AddSession(hash string, user int64) error {
	now := time.Now().Unix()
	_, err := s.db.Exec(`INSERT INTO sessions(hash,user_id,created,seen) VALUES(?,?,?,?)`, hash, user, now, now)
	return err
}

// Session returns the user if the session is valid (idle for less than idle,
// created less than max ago) and updates its last use.
func (s *Store) Session(hash string, idle, max time.Duration) (User, bool) {
	var uid, created, seen int64
	if err := s.db.QueryRow(`SELECT user_id,created,seen FROM sessions WHERE hash=?`, hash).Scan(&uid, &created, &seen); err != nil {
		return User{}, false
	}
	now := time.Now()
	if now.Sub(time.Unix(seen, 0)) > idle || now.Sub(time.Unix(created, 0)) > max {
		s.DeleteSession(hash)
		return User{}, false
	}
	if now.Unix()-seen > 60 {
		s.db.Exec(`UPDATE sessions SET seen=? WHERE hash=?`, now.Unix(), hash)
	}
	return s.UserByID(uid)
}

func (s *Store) DeleteSession(hash string) {
	s.db.Exec(`DELETE FROM sessions WHERE hash=?`, hash)
}

// PruneSessions removes the expired sessions.
func (s *Store) PruneSessions(idle, max time.Duration) {
	now := time.Now()
	s.db.Exec(`DELETE FROM sessions WHERE seen < ? OR created < ?`, now.Add(-idle).Unix(), now.Add(-max).Unix())
}
