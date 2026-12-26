// Package store: SQLite database with the settings (lists, exceptions,
// services, preferences). No DNS query is saved here.
package store

import (
	"database/sql"
	"errors"
	"fmt"
	"log"
	"os"
	"strconv"
	"strings"
	"time"

	_ "modernc.org/sqlite"
)

type Store struct {
	db  *sql.DB
	sec *sealer // encrypted credentials (nil = plain text, for tests and emergency commands)
}

const schema = `
CREATE TABLE IF NOT EXISTS sources(
  id INTEGER PRIMARY KEY,
  name TEXT NOT NULL,
  url TEXT NOT NULL UNIQUE,
  descr TEXT NOT NULL DEFAULT '',
  enabled INTEGER NOT NULL DEFAULT 0,
  builtin INTEGER NOT NULL DEFAULT 0,
  domains INTEGER NOT NULL DEFAULT 0,
  updated_at TEXT NOT NULL DEFAULT '',
  error TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS custom(
  domain TEXT NOT NULL,
  kind TEXT NOT NULL CHECK(kind IN ('block','allow')),
  PRIMARY KEY(domain, kind)
);
CREATE TABLE IF NOT EXISTS services(
  id TEXT PRIMARY KEY,
  enabled INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS upstreams(
  id INTEGER PRIMARY KEY,
  name TEXT NOT NULL UNIQUE,
  addrs TEXT NOT NULL,
  dot INTEGER NOT NULL DEFAULT 1,
  descr TEXT NOT NULL DEFAULT '',
  enabled INTEGER NOT NULL DEFAULT 0,
  builtin INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS cond_zones(
  zone TEXT PRIMARY KEY,
  servers TEXT NOT NULL,
  no_dnssec INTEGER NOT NULL DEFAULT 1
);
CREATE TABLE IF NOT EXISTS local_records(
  id INTEGER PRIMARY KEY,
  name TEXT NOT NULL,
  type TEXT NOT NULL,
  value TEXT NOT NULL,
  UNIQUE(name, type, value)
);
CREATE TABLE IF NOT EXISTS zones(
  name TEXT PRIMARY KEY,
  ttl INTEGER NOT NULL DEFAULT 300,
  serial INTEGER NOT NULL DEFAULT 1
);
CREATE TABLE IF NOT EXISTS zone_records(
  id INTEGER PRIMARY KEY,
  zone TEXT NOT NULL REFERENCES zones(name) ON DELETE CASCADE,
  host TEXT NOT NULL,
  type TEXT NOT NULL,
  value TEXT NOT NULL,
  prio INTEGER NOT NULL DEFAULT 0,
  weight INTEGER NOT NULL DEFAULT 0,
  port INTEGER NOT NULL DEFAULT 0,
  ttl INTEGER NOT NULL DEFAULT 0,
  UNIQUE(zone, host, type, value, prio, weight, port)
);
CREATE TABLE IF NOT EXISTS settings(
  key TEXT PRIMARY KEY,
  value TEXT NOT NULL
);
-- daily totals: numbers only, no domains or addresses
CREATE TABLE IF NOT EXISTS daily(
  day TEXT PRIMARY KEY,
  queries INTEGER NOT NULL DEFAULT 0,
  blocked INTEGER NOT NULL DEFAULT 0
);
-- totals of every half hour (24-hour chart): numbers only, for 8 days
CREATE TABLE IF NOT EXISTS halfhours(
  start INTEGER PRIMARY KEY,
  queries INTEGER NOT NULL DEFAULT 0,
  blocked INTEGER NOT NULL DEFAULT 0
);`

type Source struct {
	ID        int64
	Name      string
	URL       string
	Descr     string
	Enabled   bool
	Builtin   bool
	Domains   int
	UpdatedAt string
	Error     string
	Skipped   int    // list lines not understood, so ignored
	Format    string // "" = automatic, hosts, domains, adblock, regex
}

type CatalogEntry struct {
	Name, URL, Descr string
	Default          bool
}

func Open(path string, catalog []CatalogEntry) (*Store, error) {
	db, err := sql.Open("sqlite", "file:"+path+"?_pragma=journal_mode(WAL)&_pragma=busy_timeout(5000)")
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	if _, err := db.Exec(schema + rankingsSchema); err != nil {
		return nil, err
	}
	// it holds password hashes and two-step verification keys:
	// only the service user can read it (also for -wal and -shm)
	for _, f := range []string{path, path + "-wal", path + "-shm"} {
		if err := os.Chmod(f, 0o600); err != nil && !os.IsNotExist(err) {
			log.Printf("database: permissions of %s: %v", f, err)
		}
	}
	s := &Store{db: db}
	// schema updates (columns added later)
	db.Exec(`ALTER TABLE zone_records ADD COLUMN disabled INTEGER NOT NULL DEFAULT 0`)
	db.Exec(`ALTER TABLE sources ADD COLUMN skipped INTEGER NOT NULL DEFAULT 0`)
	db.Exec(`ALTER TABLE sources ADD COLUMN format TEXT NOT NULL DEFAULT ''`)
	for _, c := range []string{"proto", "host", "path"} {
		db.Exec(`ALTER TABLE upstreams ADD COLUMN ` + c + ` TEXT NOT NULL DEFAULT ''`)
	}
	if err := s.migrateAuth(); err != nil {
		return nil, err
	}
	// how it answers devices away from home: "" = does not exist, "same" = the same, or an IP
	db.Exec(`ALTER TABLE zone_records ADD COLUMN ext TEXT NOT NULL DEFAULT ''`)
	db.Exec(`ALTER TABLE local_records ADD COLUMN ext TEXT NOT NULL DEFAULT ''`)
	if _, err := db.Exec(deviceSchema + ddnsSchema); err != nil {
		return nil, err
	}
	db.Exec(`ALTER TABLE devices ADD COLUMN mac TEXT NOT NULL DEFAULT ''`)
	if _, err := db.Exec(watchSchema); err != nil {
		return nil, err
	}
	db.Exec(`ALTER TABLE watch_devices ADD COLUMN device INTEGER NOT NULL DEFAULT 0`)
	// first installation: inserts the catalogue and turns on the default lists
	var n int
	db.QueryRow(`SELECT count(*) FROM sources`).Scan(&n)
	first := n == 0
	for _, c := range catalog {
		en := 0
		if first && c.Default {
			en = 1
		}
		if _, err := db.Exec(`INSERT INTO sources(name,url,descr,enabled,builtin) VALUES(?,?,?,?,1)
			ON CONFLICT(url) DO UPDATE SET name=excluded.name, descr=excluded.descr, builtin=1`,
			c.Name, c.URL, c.Descr, en); err != nil {
			return nil, err
		}
	}
	return s, nil
}

func (s *Store) Close() error { return s.db.Close() }

func (s *Store) Sources() ([]Source, error) {
	rows, err := s.db.Query(`SELECT id,name,url,descr,enabled,builtin,domains,updated_at,error,skipped,format
		FROM sources ORDER BY builtin DESC, id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Source
	for rows.Next() {
		var x Source
		if err := rows.Scan(&x.ID, &x.Name, &x.URL, &x.Descr, &x.Enabled, &x.Builtin,
			&x.Domains, &x.UpdatedAt, &x.Error, &x.Skipped, &x.Format); err != nil {
			return nil, err
		}
		out = append(out, x)
	}
	return out, rows.Err()
}

// Errors of AddSource.
var (
	ErrSourceName = errors.New("name already used by another list")
	ErrSourceURL  = errors.New("address already present")
)

// AddSource adds a list and turns it on. With empty name it uses fallback,
// numbered if already taken. Ids are never reused: the cached file of a
// deleted list must not end up with the new one.
func (s *Store) AddSource(name, fallback, url string) error {
	src, err := s.Sources()
	if err != nil {
		return err
	}
	used := map[string]bool{}
	id, _ := strconv.ParseInt(s.Setting("source_last_id", "0"), 10, 64)
	for _, x := range src {
		if x.URL == url {
			return ErrSourceURL
		}
		used[strings.ToLower(x.Name)] = true
		id = max(id, x.ID)
	}
	if name == "" {
		name = fallback
		for i := 2; used[strings.ToLower(name)]; i++ {
			name = fmt.Sprintf("%s (%d)", fallback, i)
		}
	} else if used[strings.ToLower(name)] {
		return ErrSourceName
	}
	id++
	if err := s.SetSetting("source_last_id", strconv.FormatInt(id, 10)); err != nil {
		return err
	}
	_, err = s.db.Exec(`INSERT INTO sources(id,name,url,enabled) VALUES(?,?,?,1)`, id, name, url)
	return err
}

func (s *Store) SetSourceEnabled(id int64, on bool) error {
	_, err := s.db.Exec(`UPDATE sources SET enabled=? WHERE id=?`, on, id)
	return err
}

// SetSourceFormat changes the format of a list added by hand.
func (s *Store) SetSourceFormat(id int64, format string) error {
	_, err := s.db.Exec(`UPDATE sources SET format=? WHERE id=? AND builtin=0`, format, id)
	return err
}

func (s *Store) SetSourceEnabledByURL(url string, on bool) error {
	_, err := s.db.Exec(`UPDATE sources SET enabled=? WHERE url=?`, on, url)
	return err
}

// DeleteSource deletes only the lists added by hand.
func (s *Store) DeleteSource(id int64) error {
	if last, _ := strconv.ParseInt(s.Setting("source_last_id", "0"), 10, 64); id > last {
		if err := s.SetSetting("source_last_id", strconv.FormatInt(id, 10)); err != nil {
			return err
		}
	}
	_, err := s.db.Exec(`DELETE FROM sources WHERE id=? AND builtin=0`, id)
	return err
}

func (s *Store) SetSourceResult(id int64, domains, skipped int, errMsg string, updated bool) error {
	if updated {
		_, err := s.db.Exec(`UPDATE sources SET domains=?, skipped=?, error=?, updated_at=? WHERE id=?`,
			domains, skipped, errMsg, time.Now().UTC().Format(time.RFC3339), id)
		return err
	}
	_, err := s.db.Exec(`UPDATE sources SET domains=?, skipped=?, error=? WHERE id=?`, domains, skipped, errMsg, id)
	return err
}

func (s *Store) Custom(kind string) ([]string, error) {
	rows, err := s.db.Query(`SELECT domain FROM custom WHERE kind=? ORDER BY domain`, kind)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var d string
		rows.Scan(&d)
		out = append(out, d)
	}
	return out, rows.Err()
}

func (s *Store) AddCustom(domain, kind string) error {
	_, err := s.db.Exec(`INSERT OR IGNORE INTO custom(domain,kind) VALUES(?,?)`, domain, kind)
	return err
}

func (s *Store) DeleteCustom(domain, kind string) error {
	_, err := s.db.Exec(`DELETE FROM custom WHERE domain=? AND kind=?`, domain, kind)
	return err
}

func (s *Store) EnabledServices() (map[string]bool, error) {
	rows, err := s.db.Query(`SELECT id FROM services WHERE enabled=1`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]bool{}
	for rows.Next() {
		var id string
		rows.Scan(&id)
		out[id] = true
	}
	return out, rows.Err()
}

// SetServices replaces the list of blocked services.
func (s *Store) SetServices(ids []string) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`UPDATE services SET enabled=0`); err != nil {
		return err
	}
	for _, id := range ids {
		if _, err := tx.Exec(`INSERT INTO services(id,enabled) VALUES(?,1)
			ON CONFLICT(id) DO UPDATE SET enabled=1`, id); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// Setting reads a setting. The credentials (secretSettings) come back
// decrypted; if they do not decrypt they come back as def, as if missing.
func (s *Store) Setting(key, def string) string {
	var v string
	if err := s.db.QueryRow(`SELECT value FROM settings WHERE key=?`, key).Scan(&v); err != nil {
		return def
	}
	if secretSetting(key) {
		plain, ok := s.openValue(settingField(key), v)
		if !ok {
			return def
		}
		return plain
	}
	return v
}

// SetSetting saves a setting; the credentials (secretSettings) encrypted.
func (s *Store) SetSetting(key, value string) error {
	value = strings.TrimSpace(value)
	if secretSetting(key) {
		var err error
		if value, err = s.sealValue(settingField(key), value); err != nil {
			return err
		}
	}
	_, err := s.db.Exec(`INSERT INTO settings(key,value) VALUES(?,?)
		ON CONFLICT(key) DO UPDATE SET value=excluded.value`, key, value)
	return err
}

// ---- resolution ----

// Protocols towards a forwarder.
const (
	ProtoPlain = "plain" // unencrypted
	ProtoDoT   = "dot"
	ProtoDoH   = "doh"
	ProtoDoQ   = "doq"
)

type Upstream struct {
	ID      int64
	Name    string
	Addrs   string // IP or IP:port separated by spaces
	Proto   string // plain, dot, doh, doq
	Host    string // name in the forwarder certificate
	Path    string // DoH path, e.g. /dns-query
	Descr   string
	Enabled bool
	Builtin bool
	Default bool     // only for presets: on at the first installation
	Protos  []string // only for presets: the protocols it offers
}

// SeedUpstreams inserts the ready-made resolvers; at the first installation
// it turns on the default ones. The protocol chosen by the user is not touched.
func (s *Store) SeedUpstreams(presets []Upstream) error {
	var n int
	s.db.QueryRow(`SELECT count(*) FROM upstreams`).Scan(&n)
	for _, u := range presets {
		en := n == 0 && u.Default
		if _, err := s.db.Exec(`INSERT INTO upstreams(name,addrs,dot,proto,host,path,descr,enabled,builtin) VALUES(?,?,?,?,?,?,?,?,1)
			ON CONFLICT(name) DO UPDATE SET addrs=excluded.addrs, host=excluded.host, path=excluded.path, descr=excluded.descr, builtin=1`,
			u.Name, u.Addrs, u.Proto != ProtoPlain, u.Proto, u.Host, u.Path, u.Descr, en); err != nil {
			return err
		}
	}
	return nil
}

func (s *Store) Upstreams() ([]Upstream, error) {
	// empty proto: row written before DoH and DoQ existed, it means "dot"
	rows, err := s.db.Query(`SELECT id,name,addrs,CASE WHEN proto<>'' THEN proto WHEN dot THEN 'dot' ELSE 'plain' END,host,path,descr,enabled,builtin
		FROM upstreams ORDER BY builtin DESC, id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Upstream
	for rows.Next() {
		var u Upstream
		if err := rows.Scan(&u.ID, &u.Name, &u.Addrs, &u.Proto, &u.Host, &u.Path, &u.Descr, &u.Enabled, &u.Builtin); err != nil {
			return nil, err
		}
		out = append(out, u)
	}
	return out, rows.Err()
}

// AddUpstream adds a forwarder and turns it on.
func (s *Store) AddUpstream(u Upstream) error {
	_, err := s.db.Exec(`INSERT INTO upstreams(name,addrs,dot,proto,host,path,enabled) VALUES(?,?,?,?,?,?,1)`,
		u.Name, u.Addrs, u.Proto != ProtoPlain, u.Proto, u.Host, u.Path)
	return err
}

func (s *Store) SetUpstreamEnabled(id int64, on bool) error {
	_, err := s.db.Exec(`UPDATE upstreams SET enabled=? WHERE id=?`, on, id)
	return err
}

func (s *Store) SetUpstreamProto(id int64, proto string) error {
	_, err := s.db.Exec(`UPDATE upstreams SET proto=?, dot=? WHERE id=?`, proto, proto != ProtoPlain, id)
	return err
}

func (s *Store) DeleteUpstream(id int64) error {
	_, err := s.db.Exec(`DELETE FROM upstreams WHERE id=? AND builtin=0`, id)
	return err
}

type CondZone struct {
	Zone     string
	Servers  string
	NoDNSSEC bool
}

func (s *Store) CondZones() ([]CondZone, error) {
	rows, err := s.db.Query(`SELECT zone,servers,no_dnssec FROM cond_zones ORDER BY zone`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []CondZone
	for rows.Next() {
		var c CondZone
		if err := rows.Scan(&c.Zone, &c.Servers, &c.NoDNSSEC); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

func (s *Store) AddCondZone(zone, servers string, noDNSSEC bool) error {
	_, err := s.db.Exec(`INSERT INTO cond_zones(zone,servers,no_dnssec) VALUES(?,?,?)
		ON CONFLICT(zone) DO UPDATE SET servers=excluded.servers, no_dnssec=excluded.no_dnssec`, zone, servers, noDNSSEC)
	return err
}

func (s *Store) DeleteCondZone(zone string) error {
	_, err := s.db.Exec(`DELETE FROM cond_zones WHERE zone=?`, zone)
	return err
}

type LocalRecord struct {
	ID                int64
	Name, Type, Value string
	Ext               string // answer away from home, like ZoneRecord.Ext
}

func (s *Store) LocalRecords() ([]LocalRecord, error) {
	rows, err := s.db.Query(`SELECT id,name,type,value,ext FROM local_records ORDER BY name,type,value`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []LocalRecord
	for rows.Next() {
		var r LocalRecord
		if err := rows.Scan(&r.ID, &r.Name, &r.Type, &r.Value, &r.Ext); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// AddLocalRecord: if it already exists, it changes only the answer away from home.
func (s *Store) AddLocalRecord(name, typ, value, ext string) error {
	_, err := s.db.Exec(`INSERT INTO local_records(name,type,value,ext) VALUES(?,?,?,?)
		ON CONFLICT(name,type,value) DO UPDATE SET ext=excluded.ext`, name, typ, value, ext)
	return err
}

func (s *Store) DeleteLocalRecord(id int64) error {
	_, err := s.db.Exec(`DELETE FROM local_records WHERE id=?`, id)
	return err
}

// ---- local zones (registrar-style DNS panel) ----

type Zone struct {
	Name    string
	TTL     int
	Serial  int64
	Records int
}

type ZoneRecord struct {
	ID                 int64
	Zone, Host, Type   string
	Value              string
	Prio, Weight, Port int
	TTL                int // 0 = the one of the zone
	Disabled           bool
	Ext                string // away from home: ExtHide, ExtSame or an alternative IP
}

// Answer of a local record to whoever is not at home.
const (
	ExtHide = ""     // the name does not exist (default)
	ExtSame = "same" // the same value
)

func (s *Store) Zones() ([]Zone, error) {
	rows, err := s.db.Query(`SELECT z.name, z.ttl, z.serial, (SELECT count(*) FROM zone_records r WHERE r.zone=z.name)
		FROM zones z ORDER BY z.name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Zone
	for rows.Next() {
		var z Zone
		if err := rows.Scan(&z.Name, &z.TTL, &z.Serial, &z.Records); err != nil {
			return nil, err
		}
		out = append(out, z)
	}
	return out, rows.Err()
}

func (s *Store) Zone(name string) (Zone, bool) {
	var z Zone
	err := s.db.QueryRow(`SELECT name, ttl, serial FROM zones WHERE name=?`, name).Scan(&z.Name, &z.TTL, &z.Serial)
	return z, err == nil
}

// nextSerial: format YYYYMMDDnn, always increasing.
func nextSerial(old int64) int64 {
	today := int64(time.Now().Year()*10000+int(time.Now().Month())*100+time.Now().Day()) * 100
	if old < today {
		return today + 1
	}
	return old + 1
}

func (s *Store) AddZone(name string, ttl int) error {
	_, err := s.db.Exec(`INSERT INTO zones(name,ttl,serial) VALUES(?,?,?)`, name, ttl, nextSerial(0))
	return err
}

func (s *Store) SetZoneTTL(name string, ttl int) error {
	if _, err := s.db.Exec(`UPDATE zones SET ttl=? WHERE name=?`, ttl, name); err != nil {
		return err
	}
	return s.BumpSerial(name)
}

func (s *Store) DeleteZone(name string) error {
	if _, err := s.db.Exec(`DELETE FROM zone_records WHERE zone=?`, name); err != nil {
		return err
	}
	_, err := s.db.Exec(`DELETE FROM zones WHERE name=?`, name)
	return err
}

func (s *Store) BumpSerial(zone string) error {
	z, ok := s.Zone(zone)
	if !ok {
		return nil
	}
	_, err := s.db.Exec(`UPDATE zones SET serial=? WHERE name=?`, nextSerial(z.Serial), zone)
	return err
}

func (s *Store) ZoneRecords(zone string) ([]ZoneRecord, error) {
	q := `SELECT id,zone,host,type,value,prio,weight,port,ttl,disabled,ext FROM zone_records`
	var args []any
	if zone != "" {
		q += ` WHERE zone=?`
		args = append(args, zone)
	}
	q += ` ORDER BY zone, CASE host WHEN '@' THEN '' ELSE host END, type, prio, value`
	rows, err := s.db.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ZoneRecord
	for rows.Next() {
		var r ZoneRecord
		if err := rows.Scan(&r.ID, &r.Zone, &r.Host, &r.Type, &r.Value, &r.Prio, &r.Weight, &r.Port, &r.TTL, &r.Disabled, &r.Ext); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func (s *Store) ZoneRecord(id int64) (ZoneRecord, bool) {
	var r ZoneRecord
	err := s.db.QueryRow(`SELECT id,zone,host,type,value,prio,weight,port,ttl,disabled,ext FROM zone_records WHERE id=?`, id).
		Scan(&r.ID, &r.Zone, &r.Host, &r.Type, &r.Value, &r.Prio, &r.Weight, &r.Port, &r.TTL, &r.Disabled, &r.Ext)
	return r, err == nil
}

// SaveZoneRecord inserts (ID 0) or changes a record and updates the serial.
func (s *Store) SaveZoneRecord(r ZoneRecord) (int64, error) {
	if r.ID == 0 {
		res, err := s.db.Exec(`INSERT INTO zone_records(zone,host,type,value,prio,weight,port,ttl,disabled,ext) VALUES(?,?,?,?,?,?,?,?,?,?)`,
			r.Zone, r.Host, r.Type, r.Value, r.Prio, r.Weight, r.Port, r.TTL, r.Disabled, r.Ext)
		if err != nil {
			return 0, err
		}
		r.ID, _ = res.LastInsertId()
	} else if _, err := s.db.Exec(`UPDATE zone_records SET host=?,type=?,value=?,prio=?,weight=?,port=?,ttl=?,disabled=?,ext=? WHERE id=? AND zone=?`,
		r.Host, r.Type, r.Value, r.Prio, r.Weight, r.Port, r.TTL, r.Disabled, r.Ext, r.ID, r.Zone); err != nil {
		return 0, err
	}
	// the records that are not addresses (MX, TXT...) are seen away from home all
	// together or not at all, by name and type: the Recursor serves them
	switch r.Type {
	case "A", "AAAA", "CNAME", "ALIAS":
	default:
		if _, err := s.db.Exec(`UPDATE zone_records SET ext=? WHERE zone=? AND host=? AND type=?`, r.Ext, r.Zone, r.Host, r.Type); err != nil {
			return 0, err
		}
	}
	return r.ID, s.BumpSerial(r.Zone)
}

// ImportZone adds records already checked, in one go. The zone is created
// if missing; with replace the current records go away and the TTL changes.
func (s *Store) ImportZone(name string, ttl int, recs []ZoneRecord, replace bool) error {
	z, exists := s.Zone(name)
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if !exists || replace {
		if _, err := tx.Exec(`INSERT INTO zones(name,ttl,serial) VALUES(?,?,0) ON CONFLICT(name) DO UPDATE SET ttl=excluded.ttl`, name, ttl); err != nil {
			return err
		}
	}
	if replace {
		if _, err := tx.Exec(`DELETE FROM zone_records WHERE zone=?`, name); err != nil {
			return err
		}
	}
	for _, r := range recs {
		if _, err := tx.Exec(`INSERT INTO zone_records(zone,host,type,value,prio,weight,port,ttl,disabled,ext) VALUES(?,?,?,?,?,?,?,?,?,?)`,
			name, r.Host, r.Type, r.Value, r.Prio, r.Weight, r.Port, r.TTL, r.Disabled, r.Ext); err != nil {
			return err
		}
	}
	if _, err := tx.Exec(`UPDATE zones SET serial=? WHERE name=?`, nextSerial(z.Serial), name); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Store) SetZoneRecordDisabled(id int64, off bool) error {
	r, ok := s.ZoneRecord(id)
	if !ok {
		return nil
	}
	if _, err := s.db.Exec(`UPDATE zone_records SET disabled=? WHERE id=?`, off, id); err != nil {
		return err
	}
	return s.BumpSerial(r.Zone)
}

func (s *Store) DeleteZoneRecord(id int64) error {
	r, ok := s.ZoneRecord(id)
	if !ok {
		return nil
	}
	if _, err := s.db.Exec(`DELETE FROM zone_records WHERE id=?`, id); err != nil {
		return err
	}
	return s.BumpSerial(r.Zone)
}

// ---- daily totals ----

type Day struct {
	Day     string // YYYY-MM-DD (local time)
	Queries int64
	Blocked int64
}

// AddDaily adds the queries to the given day.
func (s *Store) AddDaily(day string, queries, blocked int64) error {
	_, err := s.db.Exec(`INSERT INTO daily(day,queries,blocked) VALUES(?,?,?)
		ON CONFLICT(day) DO UPDATE SET queries=queries+excluded.queries, blocked=blocked+excluded.blocked`,
		day, queries, blocked)
	return err
}

// Daily returns the last n days recorded, oldest first.
func (s *Store) Daily(n int) ([]Day, error) {
	rows, err := s.db.Query(`SELECT day,queries,blocked FROM (SELECT * FROM daily ORDER BY day DESC LIMIT ?) ORDER BY day`, n)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Day
	for rows.Next() {
		var d Day
		if err := rows.Scan(&d.Day, &d.Queries, &d.Blocked); err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

// PruneDaily keeps only the last days.
func (s *Store) PruneDaily(keepDays int) error {
	_, err := s.db.Exec(`DELETE FROM daily WHERE day < date('now','localtime',?)`, fmt.Sprintf("-%d days", keepDays))
	return err
}

// HalfHour: totals of the half hour starting at Start (unix).
type HalfHour struct{ Start, Queries, Blocked int64 }

// SaveHalfHours writes the totals (it does not add them up) and removes those older than 8 days.
func (s *Store) SaveHalfHours(hs []HalfHour) error {
	for _, h := range hs {
		if _, err := s.db.Exec(`INSERT INTO halfhours(start,queries,blocked) VALUES(?,?,?)
			ON CONFLICT(start) DO UPDATE SET queries=excluded.queries, blocked=excluded.blocked`,
			h.Start, h.Queries, h.Blocked); err != nil {
			return err
		}
	}
	_, err := s.db.Exec(`DELETE FROM halfhours WHERE start < ?`, time.Now().Add(-8*24*time.Hour).Unix())
	return err
}

// HalfHours: the half hours saved from since on, oldest first.
func (s *Store) HalfHours(since time.Time) ([]HalfHour, error) {
	rows, err := s.db.Query(`SELECT start,queries,blocked FROM halfhours WHERE start >= ? ORDER BY start`, since.Unix())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []HalfHour
	for rows.Next() {
		var h HalfHour
		if err := rows.Scan(&h.Start, &h.Queries, &h.Blocked); err != nil {
			return nil, err
		}
		out = append(out, h)
	}
	return out, rows.Err()
}

// ---- backup ----

// OpenAsIs opens an existing database without touching its tables, for a copy
// from before an update: Open would already bring it to this version.
func OpenAsIs(path string) (*Store, error) {
	db, err := sql.Open("sqlite", "file:"+path+"?mode=rw&_pragma=busy_timeout(5000)")
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	if err := db.Ping(); err != nil {
		db.Close()
		return nil, err
	}
	return &Store{db: db}, nil
}

// Snapshot writes a consistent copy of the database (VACUUM INTO) to path, which must not exist.
func (s *Store) Snapshot(path string) error {
	_, err := s.db.Exec(`VACUUM INTO ?`, path)
	return err
}

// CheckFile checks that path is an intact nodusDNS database.
func CheckFile(path string) error {
	db, err := sql.Open("sqlite", "file:"+path+"?mode=ro")
	if err != nil {
		return err
	}
	defer db.Close()
	var res string
	if err := db.QueryRow(`PRAGMA integrity_check`).Scan(&res); err != nil {
		return fmt.Errorf("unreadable database: %w", err)
	}
	if res != "ok" {
		return fmt.Errorf("damaged database: %s", res)
	}
	for _, t := range []string{"settings", "sources", "upstreams"} {
		var n int
		if err := db.QueryRow(`SELECT count(*) FROM ` + t).Scan(&n); err != nil {
			return fmt.Errorf("not a nodusDNS database (%s missing)", t)
		}
	}
	return nil
}

// SourceIDByURL: id of the list with that address (0 if none).
func (s *Store) SourceIDByURL(url string) int64 {
	var id int64
	s.db.QueryRow(`SELECT id FROM sources WHERE url=?`, url).Scan(&id)
	return id
}
