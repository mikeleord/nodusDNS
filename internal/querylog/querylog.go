// Package querylog: temporary query log, to understand why a
// site does not work. It is off until an administrator turns it on, it
// turns off by itself and lives only in memory: no files, no database, and a
// restart erases everything.
package querylog

import (
	"net/netip"
	"strings"
	"sync"
	"time"
)

const (
	// Max: beyond this number the oldest queries disappear.
	Max = 5000
	// Keep: how long the lines stay readable after turning off.
	Keep = time.Hour
)

// Minutes: the durations that can be chosen.
var Minutes = []int{5, 15, 30, 60}

// Entry: a query.
type Entry struct {
	At      time.Time
	From    netip.Addr
	Device  int64 // 0 = not recognised
	Name    string
	Type    uint32
	Proto   string // DNS, DoT, DoH...
	Blocked bool
}

type Log struct {
	Now func() time.Time

	mu    sync.Mutex
	rows  []Entry // ring: next is the slot of the next line
	next  int
	until time.Time // end of the recording
	wipe  time.Time // when everything is erased
	timer *time.Timer
}

func New() *Log { return &Log{Now: time.Now} }

// State: what the log is doing.
type State struct {
	On    bool
	Until time.Time // if on: when it turns off
	Wipe  time.Time // if off with some lines: when they are erased
	Rows  int
}

// expire applies the deadlines; it must be called with the lock held.
func (l *Log) expire() {
	if !l.wipe.IsZero() && !l.Now().Before(l.wipe) {
		l.clear()
	}
}

func (l *Log) clear() {
	l.rows, l.next, l.until, l.wipe = nil, 0, time.Time{}, time.Time{}
	if l.timer != nil {
		l.timer.Stop()
		l.timer = nil
	}
}

// schedule erases the lines even if nobody opens the page any more.
func (l *Log) schedule() {
	if l.timer != nil {
		l.timer.Stop()
	}
	l.timer = time.AfterFunc(l.wipe.Sub(l.Now())+time.Second, func() {
		l.mu.Lock()
		defer l.mu.Unlock()
		l.expire()
	})
}

// Start empties the log and turns it on for d.
func (l *Log) Start(d time.Duration) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.clear()
	l.until = l.Now().Add(d)
	l.wipe = l.until.Add(Keep)
	l.schedule()
}

// Stop turns off; the lines stay for Keep.
func (l *Log) Stop() {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.Now()
	if l.expire(); !now.Before(l.until) {
		return // already off
	}
	l.until, l.wipe = now, now.Add(Keep)
	l.schedule()
}

// Clear turns off and erases everything.
func (l *Log) Clear() {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.clear()
}

// State tells whether it is on and how many lines there are.
func (l *Log) State() State {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.expire()
	s := State{On: l.Now().Before(l.until), Rows: len(l.rows)}
	if s.On {
		s.Until = l.until
	} else if s.Rows > 0 {
		s.Wipe = l.wipe
	}
	return s
}

// Add records a query; when off it does nothing.
func (l *Log) Add(from []byte, dev int64, name string, qtype uint32, proto string, blocked bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.Now()
	if !now.Before(l.until) {
		return
	}
	a, _ := netip.AddrFromSlice(from)
	e := Entry{At: now, From: a.Unmap(), Device: dev, Name: clean(name), Type: qtype, Proto: proto, Blocked: blocked}
	if len(l.rows) < Max {
		l.rows = append(l.rows, e)
		return
	}
	l.rows[l.next] = e
	l.next = (l.next + 1) % Max
}

// Blocked: the last query for this name, already recorded as allowed, was
// blocked by looking at the answer (alias or DNS rebinding).
func (l *Log) Blocked(from []byte, name string, qtype uint32) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if !l.Now().Before(l.until) {
		return
	}
	a, _ := netip.AddrFromSlice(from)
	a, name = a.Unmap(), clean(name)
	for i := range l.rows {
		e := l.at(i)
		if e.Name == name && e.Type == qtype && e.From == a && !e.Blocked {
			e.Blocked = true
			return
		}
	}
}

// at: line i counting from the most recent.
func (l *Log) at(i int) *Entry {
	n := len(l.rows)
	return &l.rows[((l.next-1-i)%n+n)%n]
}

// List: at most n lines that pass match, from the most recent.
func (l *Log) List(n int, match func(Entry) bool) []Entry {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.expire()
	var out []Entry
	for i := 0; i < len(l.rows) && len(out) < n; i++ {
		if e := *l.at(i); match(e) {
			out = append(out, e)
		}
	}
	return out
}

func clean(name string) string {
	if n := strings.TrimSuffix(strings.ToLower(name), "."); n != "" {
		return n
	}
	return "."
}
