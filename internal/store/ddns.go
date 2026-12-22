package store

// DDNS names in the allowed networks: the name, the label it gives and the
// current addresses (needed by dnsdist, like the other networks).

import (
	"strings"
	"time"
)

const ddnsSchema = `
CREATE TABLE IF NOT EXISTS ddns(
  name TEXT PRIMARY KEY,
  label INTEGER NOT NULL,
  nets TEXT NOT NULL DEFAULT '',
  seen INTEGER NOT NULL DEFAULT 0,
  checked INTEGER NOT NULL DEFAULT 0,
  error TEXT NOT NULL DEFAULT ''
);`

type DDNS struct {
	Name    string
	Label   int64
	Nets    string    // networks allowed now, separated by spaces
	Seen    time.Time // last time the name answered; zero = never
	Checked time.Time
	Error   string
}

func (s *Store) DDNS() ([]DDNS, error) {
	rows, err := s.db.Query(`SELECT name,label,nets,seen,checked,error FROM ddns ORDER BY name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []DDNS
	for rows.Next() {
		var d DDNS
		var seen, checked int64
		if err := rows.Scan(&d.Name, &d.Label, &d.Nets, &seen, &checked, &d.Error); err != nil {
			return nil, err
		}
		if seen > 0 {
			d.Seen = time.Unix(seen, 0)
		}
		if checked > 0 {
			d.Checked = time.Unix(checked, 0)
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

// DDNSNets: the networks a label has thanks to the DDNS names.
func (s *Store) DDNSNets(label int64) ([]string, error) {
	l, err := s.DDNS()
	var out []string
	for _, d := range l {
		if d.Label == label {
			out = append(out, strings.Fields(d.Nets)...)
		}
	}
	return out, err
}

// SaveDDNS adds a name or changes its label.
func (s *Store) SaveDDNS(name string, label int64) error {
	_, err := s.db.Exec(`INSERT INTO ddns(name,label) VALUES(?,?) ON CONFLICT(name) DO UPDATE SET label=excluded.label`, name, label)
	return err
}

// SetDDNSResult saves the outcome of a check (only if the name is still there).
func (s *Store) SetDDNSResult(d DDNS) error {
	var seen int64
	if !d.Seen.IsZero() {
		seen = d.Seen.Unix()
	}
	_, err := s.db.Exec(`UPDATE ddns SET nets=?, seen=?, checked=?, error=? WHERE name=?`, d.Nets, seen, d.Checked.Unix(), d.Error, d.Name)
	return err
}

func (s *Store) DeleteDDNS(name string) error {
	_, err := s.db.Exec(`DELETE FROM ddns WHERE name=?`, name)
	return err
}
