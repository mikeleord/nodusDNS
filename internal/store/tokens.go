package store

// REST API tokens: the database holds only the hash.

import "time"

const tokenSchema = `
CREATE TABLE IF NOT EXISTS api_tokens(
  id INTEGER PRIMARY KEY,
  name TEXT NOT NULL,
  hash TEXT NOT NULL UNIQUE,
  full INTEGER NOT NULL DEFAULT 0,
  created INTEGER NOT NULL,
  used INTEGER NOT NULL DEFAULT 0
);`

type APIToken struct {
	ID      int64
	Name    string
	Full    bool // commands too; otherwise read only
	Created time.Time
	Used    time.Time // zero = never
}

func scanToken(row interface{ Scan(...any) error }) (APIToken, error) {
	var t APIToken
	var c, u int64
	err := row.Scan(&t.ID, &t.Name, &t.Full, &c, &u)
	t.Created = time.Unix(c, 0)
	if u > 0 {
		t.Used = time.Unix(u, 0)
	}
	return t, err
}

func (s *Store) APITokens() ([]APIToken, error) {
	rows, err := s.db.Query(`SELECT id,name,full,created,used FROM api_tokens ORDER BY name COLLATE NOCASE, id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []APIToken
	for rows.Next() {
		t, err := scanToken(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

func (s *Store) AddAPIToken(name, hash string, full bool) error {
	_, err := s.db.Exec(`INSERT INTO api_tokens(name,hash,full,created) VALUES(?,?,?,?)`, name, hash, full, time.Now().Unix())
	return err
}

func (s *Store) DeleteAPIToken(id int64) error {
	_, err := s.db.Exec(`DELETE FROM api_tokens WHERE id=?`, id)
	return err
}

// APITokenByHash looks up the token and marks its use (at most once a minute).
func (s *Store) APITokenByHash(hash string) (APIToken, bool) {
	t, err := scanToken(s.db.QueryRow(`SELECT id,name,full,created,used FROM api_tokens WHERE hash=?`, hash))
	if err != nil {
		return t, false
	}
	if now := time.Now(); now.Sub(t.Used) > time.Minute {
		s.db.Exec(`UPDATE api_tokens SET used=? WHERE id=?`, now.Unix(), t.ID)
	}
	return t, true
}

// SetService blocks or unblocks a single service.
func (s *Store) SetService(id string, on bool) error {
	_, err := s.db.Exec(`INSERT INTO services(id,enabled) VALUES(?,?)
		ON CONFLICT(id) DO UPDATE SET enabled=excluded.enabled`, id, on)
	return err
}
