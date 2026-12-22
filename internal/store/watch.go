package store

// Watched devices: devices of children and teenagers for which to alert
// if they stop making DNS queries (off for long, away from home or DNS
// changed to get around the filters). Only the time of the last query is kept
// for the device, never what it asked.

import (
	"fmt"
	"strconv"
	"time"
)

const watchSchema = `
CREATE TABLE IF NOT EXISTS watch_devices(
  id INTEGER PRIMARY KEY,
  name TEXT NOT NULL,
  ip TEXT NOT NULL UNIQUE,
  kind TEXT NOT NULL,
  hours INTEGER NOT NULL DEFAULT 0,
  enabled INTEGER NOT NULL DEFAULT 1,
  created INTEGER NOT NULL,
  last_seen INTEGER NOT NULL DEFAULT 0,
  alerted INTEGER NOT NULL DEFAULT 0
);`

// Types of followed device.
const (
	KindChild = "child"
	KindTeen  = "teen"
)

// Default threshold (hours without queries before the alert).
const DefaultWatchHours = 24

// WatchDevice: a followed device.
type WatchDevice struct {
	ID       int64
	Device   int64 // device of the list (ID, MAC, addresses); 0 = only the IP
	Off      bool  // that device is turned off in the list: it is not recognised
	Name     string
	IP       string
	Kind     string // child | teen
	Hours    int    // own threshold; 0 = the default one
	Enabled  bool   // alert on for this device
	Created  time.Time
	LastSeen time.Time // zero = never seen
	Alerted  bool      // alert sent, waiting for it to come back
}

func unixOrZero(v int64) time.Time {
	if v == 0 {
		return time.Time{}
	}
	return time.Unix(v, 0)
}

// A device of the list has its key in the ip column (NOT NULL and UNIQUE):
// whoever is not an address is ignored by the versions before this one.
func watchKey(dev int64) string { return fmt.Sprintf("dev:%d", dev) }

// WatchDevices: all the followed devices, by name. Those of the list have the
// name they have there now.
func (s *Store) WatchDevices() ([]WatchDevice, error) {
	rows, err := s.db.Query(`SELECT w.id,w.device,w.device<>0 AND coalesce(d.enabled,0)=0,coalesce(d.name,w.name) AS n,
 CASE w.device WHEN 0 THEN w.ip ELSE '' END,w.kind,w.hours,w.enabled,w.created,w.last_seen,w.alerted
FROM watch_devices w LEFT JOIN devices d ON d.id=w.device ORDER BY n COLLATE NOCASE, w.id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []WatchDevice
	for rows.Next() {
		var d WatchDevice
		var en, al int
		var c, l int64
		if err := rows.Scan(&d.ID, &d.Device, &d.Off, &d.Name, &d.IP, &d.Kind, &d.Hours, &en, &c, &l, &al); err != nil {
			return nil, err
		}
		d.Enabled, d.Alerted = en == 1, al == 1
		d.Created, d.LastSeen = time.Unix(c, 0), unixOrZero(l)
		out = append(out, d)
	}
	return out, rows.Err()
}

func b2i(b bool) int {
	if b {
		return 1
	}
	return 0
}

// AddWatchDevice adds a device (enabled).
func (s *Store) AddWatchDevice(d WatchDevice) (int64, error) {
	if d.Device != 0 {
		d.IP = watchKey(d.Device)
	}
	res, err := s.db.Exec(`INSERT INTO watch_devices(name,ip,device,kind,hours,enabled,created) VALUES(?,?,?,?,?,1,?)`,
		d.Name, d.IP, d.Device, d.Kind, d.Hours, time.Now().Unix())
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

// UpdateWatchDevice: alert on/off and threshold. Turning it off clears the alert.
func (s *Store) UpdateWatchDevice(id int64, enabled bool, hours int) error {
	q := `UPDATE watch_devices SET enabled=?, hours=? WHERE id=?`
	if !enabled {
		q = `UPDATE watch_devices SET enabled=?, hours=?, alerted=0 WHERE id=?`
	}
	_, err := s.db.Exec(q, b2i(enabled), hours, id)
	return err
}

func (s *Store) DeleteWatchDevice(id int64) error {
	_, err := s.db.Exec(`DELETE FROM watch_devices WHERE id=?`, id)
	return err
}

// SetWatchSeen: time of the last query of the device.
func (s *Store) SetWatchSeen(id int64, t time.Time) error {
	_, err := s.db.Exec(`UPDATE watch_devices SET last_seen=? WHERE id=? AND last_seen<?`, t.Unix(), id, t.Unix())
	return err
}

func (s *Store) SetWatchAlerted(id int64, v bool) error {
	_, err := s.db.Exec(`UPDATE watch_devices SET alerted=? WHERE id=?`, b2i(v), id)
	return err
}

// SilentDevices: names of the enabled devices for which the alert went out.
func (s *Store) SilentDevices() []string {
	rows, err := s.db.Query(`SELECT coalesce(d.name,w.name) AS n FROM watch_devices w LEFT JOIN devices d ON d.id=w.device
WHERE w.enabled=1 AND w.alerted=1 AND (w.device=0 OR d.enabled=1) ORDER BY n COLLATE NOCASE`)
	if err != nil {
		return nil
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var n string
		rows.Scan(&n)
		out = append(out, n)
	}
	return out
}

// WatchHours: default threshold in hours (setting watch_hours).
func (s *Store) WatchHours() int {
	if h, err := strconv.Atoi(s.Setting("watch_hours", "")); err == nil && h >= 1 && h <= 24*14 {
		return h
	}
	return DefaultWatchHours
}
