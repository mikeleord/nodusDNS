// Package queryhistory: official «Query log» module. When on, it keeps every
// query with its answer (device, domain, outcome, reason of the block, answer
// code, time) in one SQLite file per day, in <data_dir>/querylog.
//
// The queries and the answers arrive from dnsdist (internal/pblog); dnsdist
// sends the answers only while the file query_log_on exists. The rows wait in
// memory and go to disk once a minute, at the round of the plugins: whoever
// reads the log (Search) writes them first. DNS never waits for the disk: if
// the rows are too many or the disk does not answer, they are lost and counted.
// The same when the disk of the server is almost full (stopFree): the recording
// pauses, the files stay readable and it starts again by itself (resumeFree).
//
// When off it keeps nothing in memory and records nothing. The files already
// written stay until they expire (Expire) or are deleted (Wipe). They are not
// in the backups and not in the API.
package queryhistory

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"nodusdns/internal/health"
	"nodusdns/internal/pblog"
	"nodusdns/internal/plugins"
)

// ID of the module.
const ID = "query-log"

const (
	// maxRows: rows waiting for the disk; beyond this the new ones are lost.
	maxRows = 20000
	// earlyRows: with these many rows the disk is not made to wait for the round.
	earlyRows = 5000
	// maxPending: queries waiting for the answer.
	maxPending = 20000
	// noAnswer: after this time a query is recorded without an answer.
	noAnswer = 15 * time.Second
	// maxAnswer: characters kept of an answer.
	maxAnswer = 300
	// stopFree, resumeFree: free space on the disk of the files below which the
	// recording pauses, and above which it starts again. Two values, so that it
	// does not go on and off around one.
	stopFree   = 500 << 20
	resumeFree = 700 << 20
)

// Days: the durations that can be chosen.
var Days = []int{1, 7, 15, 30}

// Default is the module of the program; main connects it with Setup.
var Default = &Module{}

func init() { plugins.Register(Default) }

// Config: the configuration of the module.
type Config struct {
	Days     int     `json:"days"`          // full days kept, besides today
	MaxMB    int     `json:"max_mb"`        // space of all the files
	Problems bool    `json:"only_problems"` // only blocked queries and errors
	SaveIP   bool    `json:"save_ip"`
	Answers  bool    `json:"save_answers"`
	Only     []int64 `json:"only_devices"` // empty = all
	Skip     []int64 `json:"skip_devices"`
}

const defaults = `{"days": 7, "max_mb": 500, "only_problems": false, "save_ip": false, "save_answers": true, "only_devices": [], "skip_devices": []}`

// ParseConfig reads the configuration; what is missing or wrong gets the default.
func ParseConfig(b json.RawMessage) Config {
	var c Config
	json.Unmarshal([]byte(defaults), &c)
	if len(b) > 0 {
		var x = c
		if json.Unmarshal(b, &x) == nil {
			c = x
		}
	}
	if !slices.Contains(Days, c.Days) {
		c.Days = 7
	}
	if c.MaxMB < 10 {
		c.MaxMB = 500
	}
	return c
}

// wants tells whether the queries of a device are recorded.
func (c *Config) wants(dev int64) bool {
	return (len(c.Only) == 0 || slices.Contains(c.Only, dev)) && !slices.Contains(c.Skip, dev)
}

// Entry: a query with its answer.
type Entry struct {
	At      time.Time
	Device  int64      // 0 = not recognised
	IP      netip.Addr // only if the configuration saves it
	Name    string
	Type    uint32
	Class   uint32
	Proto   string
	Blocked bool
	Why     string // reason of the block: list, personal, profile, plugin, bypass, cname, rebind
	From    string // pblog.FromResolver, pblog.FromLocal, empty = no answer
	RCode   uint32
	Took    time.Duration
	Answer  string
}

// problem: what the «only problems» mode records.
func (e *Entry) problem() bool { return e.Blocked || e.From == "" || e.RCode != 0 }

// Module: the module.
type Module struct {
	Now  func() time.Time
	Free func(path string) (free, total uint64, err error) // nil = health.DiskFree

	dir  string // folder of the files
	flag string // file that tells dnsdist to send the answers
	loc  func() *time.Location

	mu      sync.Mutex // the fields below: never held while writing to disk
	on      bool
	conf    Config
	pending map[string]*Entry // by ID of the message
	rows    []Entry           // complete, waiting for the disk
	lost    uint64
	full    bool
	low     bool                // the disk is almost full: nothing is written
	free    uint64              // free space at the last check
	kick    bool                // an early writing is already running
	recent  []Entry             // the last ones, also if they are not saved
	live    map[chan Entry]bool // open live views
	closed  bool                // no more live views

	allowed atomic.Pointer[func() bool]

	disk  sync.Mutex // the files; taken before mu, never after
	today *day
}

// Setup: data folder and time zone of the panel. To be called before the
// plugins start; the answers stay off until the module turns on.
func (m *Module) Setup(dataDir string, loc func() *time.Location) {
	m.dir = filepath.Join(dataDir, "querylog")
	m.flag = filepath.Join(dataDir, "query_log_on")
	m.loc = loc
	os.Remove(m.flag)
}

func (m *Module) now() time.Time {
	if m.Now != nil {
		return m.Now()
	}
	return time.Now()
}

// Manifest: like plugin.json.
func (*Module) Manifest() plugins.Manifest {
	return plugins.Manifest{
		ID:          ID,
		Name:        "Query log",
		Version:     "1.0",
		Description: "Records every request with its outcome, to understand why a site or an app does not work: who asked for what, whether it was blocked and why. It stays on this server, one file per day, for the days you choose. Tell the people who use the network before turning it on.",
		Author:      "nodusDNS",
		Config:      json.RawMessage(defaults),
	}
}

// checkDisk pauses the recording when the disk is almost full and starts it
// again when there is room. If the free space cannot be read, it records.
func (m *Module) checkDisk() {
	read := m.Free
	if read == nil {
		read = health.DiskFree
	}
	free, _, err := read(m.dir)
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.on {
		return
	}
	was := m.low
	m.free = free
	m.low = err == nil && (free < stopFree || m.low && free <= resumeFree)
	switch {
	case m.low && !was:
		log.Printf("query log: paused, only %s free on the disk", health.HumanBytes(free))
	case was && !m.low:
		log.Printf("query log: recording again")
	}
}

// Tick: once a minute the rows go to disk and the old files go away, also when
// the rows cannot be written. The first round turns the recording on.
func (m *Module) Tick(_ context.Context, in plugins.Input) (plugins.Output, error) {
	if m.dir == "" {
		return plugins.Output{}, fmt.Errorf("module not connected")
	}
	c := ParseConfig(in.Config)
	if err := os.MkdirAll(m.dir, 0o700); err != nil {
		return plugins.Output{}, err
	}
	if _, err := os.Stat(m.flag); err != nil {
		// dnsdist runs as another user: it only looks whether it is there
		if err := os.WriteFile(m.flag, nil, 0o644); err != nil {
			return plugins.Output{}, err
		}
	}
	m.mu.Lock()
	m.conf, m.on = c, true
	if m.pending == nil {
		m.pending = map[string]*Entry{}
	}
	m.mu.Unlock()
	if !m.allow() { // turned off while this round was starting
		m.Stop()
		return plugins.Output{}, nil
	}
	m.checkDisk()
	err := m.Flush()
	return plugins.Output{}, errors.Join(err, m.prune())
}

// Configure applies a configuration just saved, without waiting for the round.
func (m *Module) Configure(conf []byte) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.on {
		m.conf = ParseConfig(conf)
	}
}

// Stop: turned off. The rows go to disk, the memory is freed and dnsdist stops
// sending the answers. The files stay.
func (m *Module) Stop() {
	if m.dir == "" {
		return
	}
	os.Remove(m.flag)
	m.mu.Lock()
	was := m.on
	m.on = false
	m.endLiveLocked()
	m.mu.Unlock()
	if was {
		if err := m.Flush(); err != nil {
			log.Printf("query log: %v", err)
		}
	}
	m.disk.Lock()
	defer m.disk.Unlock()
	m.closeDay()
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.on {
		m.pending, m.rows, m.lost, m.full, m.low = nil, nil, 0, false, false
	}
}

// Query: a query arrived (from is copied).
func (m *Module) Query(q pblog.Message, why string, blocked bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.on || !m.conf.wants(q.Device) {
		return
	}
	if len(m.pending) >= maxPending || q.ID == "" {
		m.lost++
		return
	}
	e := &Entry{At: q.At, Device: q.Device, Name: clean(q.QName), Type: q.QType, Class: q.QClass, Proto: q.Proto, Blocked: blocked, Why: why}
	if e.At.IsZero() {
		e.At = m.now()
	}
	if m.conf.SaveIP {
		a, _ := netip.AddrFromSlice(q.From)
		e.IP = a.Unmap()
	}
	m.pending[q.ID] = e
}

// Blocked: a query recorded as allowed was blocked by looking at its answer,
// which arrives right after.
func (m *Module) Blocked(a pblog.Message, why string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if e := m.pending[a.ID]; e != nil {
		e.Blocked, e.Why = true, why
	}
}

// Answer: the answer to a query: the row is complete.
func (m *Module) Answer(a pblog.Message) {
	m.mu.Lock()
	defer m.mu.Unlock()
	e := m.pending[a.ID]
	if e == nil {
		return // off, device not recorded, or query from before turning on
	}
	delete(m.pending, a.ID)
	e.From, e.RCode = a.ServerIdentity, a.RCode
	if !a.QueryAt.IsZero() && a.At.After(a.QueryAt) {
		e.Took = a.At.Sub(a.QueryAt)
	}
	if m.conf.Answers && !e.Blocked {
		e.Answer = strings.Join(a.Answer, ", ")
		if len(e.Answer) > maxAnswer {
			e.Answer = strings.ToValidUTF8(e.Answer[:maxAnswer], "") + "…"
		}
	}
	m.addLocked(*e)
}

func (m *Module) addLocked(e Entry) {
	if m.on {
		m.showLocked(e)
	}
	if m.conf.Problems && !e.problem() {
		return
	}
	if m.full || m.low || len(m.rows) >= maxRows {
		m.lost++
		return
	}
	m.rows = append(m.rows, e)
	if len(m.rows) >= earlyRows && !m.kick {
		m.kick = true
		go func() {
			err := m.Flush()
			m.mu.Lock()
			m.kick = false
			m.mu.Unlock()
			if err != nil {
				log.Printf("query log: %v", err)
			}
		}()
	}
}

// Status: what the module is doing.
type Status struct {
	On      bool
	Config  Config
	Waiting int    // rows in memory
	Lost    uint64 // rows lost since it was turned on
	Full    bool   // today alone fills the space: nothing is recorded
	LowDisk bool   // the disk is almost full: nothing is recorded
	Free    uint64 // free space on the disk at the last check
	Days    int    // files
	Bytes   int64
}

// Status tells what the module is doing and how much space it takes.
func (m *Module) Status() Status {
	m.mu.Lock()
	s := Status{On: m.on, Config: m.conf, Waiting: len(m.rows), Lost: m.lost, Full: m.full, LowDisk: m.low, Free: m.free}
	m.mu.Unlock()
	fs, _ := m.files()
	for _, f := range fs {
		s.Days++
		s.Bytes += f.size
	}
	return s
}

func clean(name string) string {
	if n := strings.TrimSuffix(strings.ToLower(name), "."); n != "" {
		return n
	}
	return "."
}
