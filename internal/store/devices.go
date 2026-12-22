package store

// Devices (ID in the DoH/DoT address, label, profile) and profiles with
// schedules. Only the user's choices live here: never what a device asks
// nor when.

import (
	"encoding/json"
	"errors"
	"time"
)

const deviceSchema = `
CREATE TABLE IF NOT EXISTS profiles(
  id INTEGER PRIMARY KEY,
  name TEXT NOT NULL UNIQUE COLLATE NOCASE,
  rules TEXT NOT NULL DEFAULT '{}'
);
CREATE TABLE IF NOT EXISTS labels(
  id INTEGER PRIMARY KEY,
  name TEXT NOT NULL UNIQUE COLLATE NOCASE,
  nets TEXT NOT NULL DEFAULT '',
  inside INTEGER NOT NULL DEFAULT 0
);
INSERT OR IGNORE INTO labels(id,name,inside) VALUES(1,'Home',1),(2,'Guests',0);
CREATE TABLE IF NOT EXISTS devices(
  id INTEGER PRIMARY KEY,
  name TEXT NOT NULL UNIQUE COLLATE NOCASE,
  ident TEXT NOT NULL UNIQUE,
  nets TEXT NOT NULL DEFAULT '',
  label INTEGER NOT NULL DEFAULT 0,
  profile INTEGER NOT NULL DEFAULT 0,
  enabled INTEGER NOT NULL DEFAULT 1,
  created INTEGER NOT NULL
);`

// Default labels: they cannot be removed or renamed.
const (
	LabelNone  = 0 // the network the device comes from decides
	LabelHome  = 1 // its networks are in the dns_acl setting
	LabelGuest = 2
)

// Label: like the network zones of a firewall. Its networks can use the
// DNS; Inside tells whether it sees the internal values of the local zones.
type Label struct {
	ID      int64
	Name    string
	Nets    string // separated by spaces; empty for Home (see dns_acl)
	Inside  bool
	Devices int // how many devices use it
}

func (l Label) Builtin() bool { return l.ID <= LabelGuest }

func (s *Store) Labels() ([]Label, error) {
	rows, err := s.db.Query(`SELECT l.id,l.name,l.nets,l.inside,(SELECT count(*) FROM devices d WHERE d.label=l.id) FROM labels l ORDER BY l.id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Label
	for rows.Next() {
		var l Label
		if err := rows.Scan(&l.ID, &l.Name, &l.Nets, &l.Inside, &l.Devices); err != nil {
			return nil, err
		}
		out = append(out, l)
	}
	return out, rows.Err()
}

func (s *Store) SaveLabel(l Label) (int64, error) {
	if l.ID == 0 {
		res, err := s.db.Exec(`INSERT INTO labels(name,nets,inside) VALUES(?,?,?)`, l.Name, l.Nets, b2i(l.Inside))
		if err != nil {
			return 0, err
		}
		return res.LastInsertId()
	}
	_, err := s.db.Exec(`UPDATE labels SET name=?,nets=?,inside=? WHERE id=?`, l.Name, l.Nets, b2i(l.Inside), l.ID)
	return l.ID, err
}

// DeleteLabel: its devices become Guests, so nobody ends up
// seeing the internal values without wanting to.
func (s *Store) DeleteLabel(id int64) error {
	if id <= LabelGuest {
		return errors.New("the Home and Guests labels cannot be removed")
	}
	if _, err := s.db.Exec(`UPDATE devices SET label=? WHERE label=?`, LabelGuest, id); err != nil {
		return err
	}
	if _, err := s.db.Exec(`UPDATE ddns SET label=? WHERE label=?`, LabelGuest, id); err != nil {
		return err
	}
	_, err := s.db.Exec(`DELETE FROM labels WHERE id=?`, id)
	return err
}

type Device struct {
	ID      int64
	Name    string
	Ident   string // e.g. mikrotik-x7k2m9qa: in the DoH path or in the DoT/DoQ name
	MAC     string // MAC addresses (optional), separated by spaces
	Nets    string // addresses or networks (optional), separated by spaces
	Label   int64  // LabelNone = the network decides
	Profile int64  // 0 = rules of the whole network
	Enabled bool
	Created time.Time
}

// Profile: own rules of a group of devices.
type Profile struct {
	ID      int64
	Name    string
	Rules   ProfileRules
	Devices int // how many devices use it
}

type ProfileRules struct {
	NoNetwork bool     `json:"no_network,omitempty"` // ignores the blocks of the whole network
	Safe      bool     `json:"safe,omitempty"`       // safe search on all engines
	Services  []string `json:"services,omitempty"`   // services always blocked
	Timed     []string `json:"timed,omitempty"`      // services blocked during the schedules
	Permit    []string `json:"permit,omitempty"`     // services allowed even if the network blocks them
	Block     []string `json:"block,omitempty"`
	Allow     []string `json:"allow,omitempty"`
	Slots     []Slot   `json:"slots,omitempty"`
}

// Slot: a time slot. If To <= From it ends the next day.
type Slot struct {
	Days [7]bool `json:"days"` // Monday = 0
	From int     `json:"from"` // minutes from midnight
	To   int     `json:"to"`
	All  bool    `json:"all"` // blocks everything; otherwise only the "during the schedules" services
}

func (s *Store) Devices() ([]Device, error) {
	rows, err := s.db.Query(`SELECT id,name,ident,mac,nets,label,profile,enabled,created FROM devices ORDER BY name COLLATE NOCASE, id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Device
	for rows.Next() {
		var d Device
		var c int64
		if err := rows.Scan(&d.ID, &d.Name, &d.Ident, &d.MAC, &d.Nets, &d.Label, &d.Profile, &d.Enabled, &c); err != nil {
			return nil, err
		}
		d.Created = time.Unix(c, 0)
		out = append(out, d)
	}
	return out, rows.Err()
}

func (s *Store) Device(id int64) (Device, bool) {
	all, _ := s.Devices()
	for _, d := range all {
		if d.ID == id {
			return d, true
		}
	}
	return Device{}, false
}

// SaveDevice inserts (ID 0) or changes a device.
func (s *Store) SaveDevice(d Device) (int64, error) {
	if d.ID == 0 {
		res, err := s.db.Exec(`INSERT INTO devices(name,ident,mac,nets,label,profile,enabled,created) VALUES(?,?,?,?,?,?,?,?)`,
			d.Name, d.Ident, d.MAC, d.Nets, d.Label, d.Profile, b2i(d.Enabled), time.Now().Unix())
		if err != nil {
			return 0, err
		}
		return res.LastInsertId()
	}
	_, err := s.db.Exec(`UPDATE devices SET name=?,ident=?,mac=?,nets=?,label=?,profile=?,enabled=? WHERE id=?`,
		d.Name, d.Ident, d.MAC, d.Nets, d.Label, d.Profile, b2i(d.Enabled), d.ID)
	return d.ID, err
}

// DeleteDevice: it is no longer watched either.
func (s *Store) DeleteDevice(id int64) error {
	if _, err := s.db.Exec(`DELETE FROM watch_devices WHERE device=? AND device<>0`, id); err != nil {
		return err
	}
	_, err := s.db.Exec(`DELETE FROM devices WHERE id=?`, id)
	return err
}

func (s *Store) Profiles() ([]Profile, error) {
	rows, err := s.db.Query(`SELECT p.id,p.name,p.rules,(SELECT count(*) FROM devices d WHERE d.profile=p.id) FROM profiles p ORDER BY p.name COLLATE NOCASE`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Profile
	for rows.Next() {
		var p Profile
		var js string
		if err := rows.Scan(&p.ID, &p.Name, &js, &p.Devices); err != nil {
			return nil, err
		}
		if err := json.Unmarshal([]byte(js), &p.Rules); err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

func (s *Store) Profile(id int64) (Profile, bool) {
	all, _ := s.Profiles()
	for _, p := range all {
		if p.ID == id {
			return p, true
		}
	}
	return Profile{}, false
}

func (s *Store) SaveProfile(p Profile) (int64, error) {
	js, err := json.Marshal(p.Rules)
	if err != nil {
		return 0, err
	}
	if p.ID == 0 {
		res, err := s.db.Exec(`INSERT INTO profiles(name,rules) VALUES(?,?)`, p.Name, string(js))
		if err != nil {
			return 0, err
		}
		return res.LastInsertId()
	}
	_, err = s.db.Exec(`UPDATE profiles SET name=?,rules=? WHERE id=?`, p.Name, string(js), p.ID)
	return p.ID, err
}

// DeleteProfile: the devices that used it go back to the rules of the network.
func (s *Store) DeleteProfile(id int64) error {
	if _, err := s.db.Exec(`UPDATE devices SET profile=0 WHERE profile=?`, id); err != nil {
		return err
	}
	_, err := s.db.Exec(`DELETE FROM profiles WHERE id=?`, id)
	return err
}
