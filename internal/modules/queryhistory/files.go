package queryhistory

import (
	"database/sql"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	_ "modernc.org/sqlite"
)

// The domains are in a table of their own: each is written once a day and the
// rows hold only its number. rname is the name with the labels reversed
// (com.example.www): so *.example.com is a range of the index.
const schema = `
CREATE TABLE IF NOT EXISTS d(id INTEGER PRIMARY KEY, name TEXT NOT NULL UNIQUE, rname TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS d_rname ON d(rname);
CREATE TABLE IF NOT EXISTS q(
 id INTEGER PRIMARY KEY, ts INTEGER NOT NULL, dev INTEGER NOT NULL, ip TEXT NOT NULL, dom INTEGER NOT NULL,
 qtype INTEGER NOT NULL, qclass INTEGER NOT NULL, proto TEXT NOT NULL, blocked INTEGER NOT NULL, why TEXT NOT NULL,
 src TEXT NOT NULL, rcode INTEGER NOT NULL, ms INTEGER NOT NULL, answer TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS q_ts ON q(ts);
CREATE INDEX IF NOT EXISTS q_dom ON q(dom);`

const dayLayout = "2006-01-02"

// maxIDs: domains whose number is remembered while writing.
const maxIDs = 20000

// day: the file being written.
type day struct {
	name string
	db   *sql.DB
	ids  map[string]int64
}

type file struct {
	day, path string
	size      int64 // with the -wal and -shm files
}

// files: the files of the log, from the oldest.
func (m *Module) files() ([]file, error) {
	ents, err := os.ReadDir(m.dir)
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var out []file
	for _, e := range ents { // in name order, that is, by date
		d, ok := strings.CutPrefix(e.Name(), "querylog-")
		d, ok2 := strings.CutSuffix(d, ".db")
		if _, err := time.Parse(dayLayout, d); !ok || !ok2 || err != nil {
			continue
		}
		f := file{day: d, path: filepath.Join(m.dir, e.Name())}
		for _, s := range []string{"", "-wal", "-shm"} {
			if fi, err := os.Stat(f.path + s); err == nil {
				f.size += fi.Size()
			}
		}
		out = append(out, f)
	}
	return out, nil
}

func (f file) remove() error {
	err := os.Remove(f.path)
	os.Remove(f.path + "-wal")
	os.Remove(f.path + "-shm")
	return err
}

// closeDay closes the file being written; m.disk must be held.
func (m *Module) closeDay() {
	if m.today != nil {
		m.today.db.Close() // the last connection empties the -wal
		m.today = nil
	}
}

// openDay: the file of a day, open for writing; m.disk must be held.
func (m *Module) openDay(name string) (*day, error) {
	if m.today != nil && m.today.name == name {
		return m.today, nil
	}
	m.closeDay()
	if err := os.MkdirAll(m.dir, 0o700); err != nil {
		return nil, err
	}
	path := filepath.Join(m.dir, "querylog-"+name+".db")
	// SQLite gives the -wal and -shm files the permissions of this one
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	f.Close()
	db, err := sql.Open("sqlite", "file:"+path+"?_pragma=journal_mode(WAL)&_pragma=synchronous(NORMAL)&_pragma=cache_size(-2000)&_pragma=busy_timeout(5000)")
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	if _, err := db.Exec(schema); err != nil {
		db.Close()
		return nil, fmt.Errorf("%s: %w", filepath.Base(path), err)
	}
	m.today = &day{name: name, db: db, ids: map[string]int64{}}
	return m.today, nil
}

// Flush writes the waiting rows to disk. On error they stay in memory for the
// next time, up to maxRows. While the disk is almost full it writes nothing.
func (m *Module) Flush() error {
	m.disk.Lock()
	defer m.disk.Unlock()
	m.mu.Lock()
	// queries that never had an answer
	limit := m.now().Add(-noAnswer)
	for id, e := range m.pending {
		if e.At.Before(limit) || !m.on {
			delete(m.pending, id)
			m.addLocked(*e)
		}
	}
	rows := m.rows
	m.rows = nil
	if m.low { // paused: the rows arrived before the check are not kept in memory
		m.lost += uint64(len(rows))
		rows = nil
	}
	m.mu.Unlock()
	if len(rows) == 0 {
		return nil
	}
	slices.SortStableFunc(rows, func(a, b Entry) int { return a.At.Compare(b.At) })
	loc := m.loc()
	for len(rows) > 0 {
		name := rows[0].At.In(loc).Format(dayLayout)
		n := 1
		for n < len(rows) && rows[n].At.In(loc).Format(dayLayout) == name {
			n++
		}
		d, err := m.openDay(name)
		if err == nil {
			err = d.write(rows[:n])
		}
		if err != nil {
			m.closeDay()
			m.mu.Lock()
			defer m.mu.Unlock()
			keep := min(len(rows), max(0, maxRows-len(m.rows)))
			m.lost += uint64(len(rows) - keep)
			m.rows = append(rows[len(rows)-keep:len(rows):len(rows)], m.rows...)
			return fmt.Errorf("writing the query log: %w", err)
		}
		rows = rows[n:]
	}
	return nil
}

func (d *day) write(rows []Entry) error {
	tx, err := d.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	st, err := tx.Prepare(`INSERT INTO q(ts,dev,ip,dom,qtype,qclass,proto,blocked,why,src,rcode,ms,answer) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)`)
	if err != nil {
		return err
	}
	defer st.Close()
	if len(d.ids) > maxIDs {
		clear(d.ids)
	}
	fresh := map[string]int64{} // remembered only if the transaction succeeds
	for _, e := range rows {
		id := d.ids[e.Name]
		if id == 0 {
			id = fresh[e.Name]
		}
		if id == 0 {
			if _, err := tx.Exec(`INSERT OR IGNORE INTO d(name,rname) VALUES(?,?)`, e.Name, reverse(e.Name)); err != nil {
				return err
			}
			if err := tx.QueryRow(`SELECT id FROM d WHERE name=?`, e.Name).Scan(&id); err != nil {
				return err
			}
			fresh[e.Name] = id
		}
		ip := ""
		if e.IP.IsValid() {
			ip = e.IP.String()
		}
		if _, err := st.Exec(e.At.UnixMilli(), e.Device, ip, id, e.Type, e.Class, e.Proto, e.Blocked, e.Why, e.From, e.RCode, e.Took.Milliseconds(), e.Answer); err != nil {
			return err
		}
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	for k, v := range fresh {
		d.ids[k] = v
	}
	return nil
}

// Expire deletes the files older than the chosen days, also when the module is
// off: main calls it every hour with the configuration of the module.
func (m *Module) Expire(conf []byte) error {
	return m.expire(ParseConfig(conf))
}

// prune: old files and space, with the configuration in use.
func (m *Module) prune() error {
	m.mu.Lock()
	c := m.conf
	m.mu.Unlock()
	return m.expire(c)
}

func (m *Module) expire(c Config) error {
	m.disk.Lock()
	defer m.disk.Unlock()
	fs, err := m.files()
	if err != nil {
		return err
	}
	now := m.now().In(m.loc())
	today := now.Format(dayLayout)
	oldest := now.AddDate(0, 0, -c.Days).Format(dayLayout)
	var total int64
	for _, f := range fs {
		total += f.size
	}
	limit := int64(c.MaxMB) << 20
	for _, f := range fs {
		if f.day >= today || f.day >= oldest && total <= limit {
			continue
		}
		if m.today != nil && m.today.name == f.day {
			m.closeDay()
		}
		if err := f.remove(); err != nil {
			return err
		}
		total -= f.size
	}
	// today is never deleted: if it fills the space alone, the recording waits
	m.mu.Lock()
	m.full = total > limit
	m.mu.Unlock()
	return nil
}

// Wipe deletes everything, on disk and in memory.
func (m *Module) Wipe() error {
	m.disk.Lock()
	defer m.disk.Unlock()
	m.closeDay()
	m.mu.Lock()
	m.rows, m.recent, m.full, m.lost = nil, nil, false, 0
	clear(m.pending)
	m.mu.Unlock()
	fs, err := m.files()
	if err != nil {
		return err
	}
	for _, f := range fs {
		if err := f.remove(); err != nil {
			return err
		}
	}
	return nil
}

// Filter: what to look for; the empty fields do not count.
type Filter struct {
	From, To time.Time // To excluded
	Device   *int64    // 0 = not recognised
	IP       netip.Addr
	Domain   string // example.com, or *.example.com for the domain and what is under it
	Contains string // part of a name
	Type     uint32
	Class    uint32
	Proto    string
	RCode    *uint32
	Blocked  *bool
	Problems bool // blocked, errors or no answer
	Before   Cursor
}

// Cursor: position of a row, to continue from there with the older ones.
type Cursor struct {
	TS, ID int64
}

// Row: a recorded query.
type Row struct {
	Entry
	Pos   Cursor
	N     int       // how many, in the merged rows
	First time.Time // time of the first one
}

// Search: at most n rows that pass the filter, from the most recent.
func (m *Module) Search(f Filter, n int) ([]Row, error) {
	if err := m.Flush(); err != nil {
		return nil, err
	}
	fs, err := m.files()
	if err != nil {
		return nil, err
	}
	where, args := f.sql()
	loc := m.loc()
	// a day of margin: the time zone may have changed after the writing
	first, last := "", "9999"
	if !f.From.IsZero() {
		first = f.From.In(loc).AddDate(0, 0, -1).Format(dayLayout)
	}
	end := f.To
	if f.Before.TS > 0 {
		if t := time.UnixMilli(f.Before.TS); end.IsZero() || t.Before(end) {
			end = t
		}
	}
	if !end.IsZero() {
		last = end.In(loc).AddDate(0, 0, 1).Format(dayLayout)
	}
	var out []Row
	for i := len(fs) - 1; i >= 0 && len(out) < n; i-- {
		if fs[i].day < first || fs[i].day > last {
			continue
		}
		rs, err := searchFile(fs[i].path, where, args, n-len(out))
		if os.IsNotExist(err) { // expired in the meantime
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("%s: %w", filepath.Base(fs[i].path), err)
		}
		out = append(out, rs...)
	}
	return out, nil
}

func (f *Filter) sql() (string, []any) {
	w, args := []string{"1"}, []any{}
	add := func(cond string, a ...any) { w, args = append(w, cond), append(args, a...) }
	if !f.From.IsZero() {
		add("q.ts>=?", f.From.UnixMilli())
	}
	if !f.To.IsZero() {
		add("q.ts<?", f.To.UnixMilli())
	}
	if f.Before.TS > 0 {
		add("(q.ts<? OR q.ts=? AND q.id<?)", f.Before.TS, f.Before.TS, f.Before.ID)
	}
	if f.Device != nil {
		add("q.dev=?", *f.Device)
	}
	if f.IP.IsValid() {
		add("q.ip=?", f.IP.Unmap().String())
	}
	if d, sub := strings.CutPrefix(f.Domain, "*."); f.Domain != "" {
		d = clean(d)
		if sub {
			r := reverse(d)
			// '/' comes right after '.'
			add("q.dom IN (SELECT id FROM d WHERE rname=? OR rname>=? AND rname<?)", r, r+".", r+"/")
		} else {
			add("q.dom IN (SELECT id FROM d WHERE name=?)", d)
		}
	}
	if f.Contains != "" {
		add("q.dom IN (SELECT id FROM d WHERE instr(name,?))", strings.ToLower(f.Contains))
	}
	if f.Class != 0 {
		add("q.qclass=?", f.Class)
	}
	if f.Type != 0 {
		add("q.qtype=?", f.Type)
	}
	if f.Proto != "" {
		add("q.proto=?", f.Proto)
	}
	if f.RCode != nil {
		add("q.rcode=? AND q.src<>''", *f.RCode)
	}
	if f.Blocked != nil {
		add("q.blocked=?", *f.Blocked)
	}
	if f.Problems {
		add("(q.blocked=1 OR q.rcode<>0 OR q.src='')")
	}
	return strings.Join(w, " AND "), args
}

func searchFile(path, where string, args []any, n int) ([]Row, error) {
	return readFile(path, `SELECT q.id,q.ts,q.dev,q.ip,d.name,q.qtype,q.qclass,q.proto,q.blocked,q.why,q.src,q.rcode,q.ms,q.answer,1,q.ts
FROM q JOIN d ON d.id=q.dom WHERE `+where+` ORDER BY q.ts DESC,q.id DESC LIMIT ?`, append(slices.Clone(args), n))
}

func readFile(path, query string, args []any) ([]Row, error) {
	if _, err := os.Stat(path); err != nil {
		return nil, err
	}
	db, err := sql.Open("sqlite", "file:"+path+"?mode=ro&_pragma=busy_timeout(5000)")
	if err != nil {
		return nil, err
	}
	defer db.Close()
	rs, err := db.Query(query, args...)
	if err != nil {
		return nil, err
	}
	defer rs.Close()
	var out []Row
	for rs.Next() {
		var r Row
		var ip string
		var ms, first int64
		if err := rs.Scan(&r.Pos.ID, &r.Pos.TS, &r.Device, &ip, &r.Name, &r.Type, &r.Class, &r.Proto, &r.Blocked, &r.Why, &r.From, &r.RCode, &ms, &r.Answer, &r.N, &first); err != nil {
			return nil, err
		}
		r.First = time.UnixMilli(first)
		r.At, r.Took = time.UnixMilli(r.Pos.TS), time.Duration(ms)*time.Millisecond
		if ip != "" {
			r.IP, _ = netip.ParseAddr(ip)
		}
		out = append(out, r)
	}
	return out, rs.Err()
}

// reverse: www.example.com -> com.example.www
func reverse(name string) string {
	p := strings.Split(name, ".")
	slices.Reverse(p)
	return strings.Join(p, ".")
}
