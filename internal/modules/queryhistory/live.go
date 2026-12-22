package queryhistory

import (
	"slices"
	"strings"
	"time"
)

const (
	// maxRecent: last rows kept in memory, to fill the live view when it opens.
	maxRecent = 500
	// maxQueue: rows waiting for a live view; a slow one loses the new ones.
	maxQueue = 2000
	// maxLive: live views open at the same time.
	maxLive = 20
)

// Allow: when set, tells whether the module is turned on in the panel. A round
// that started before the turning off must not turn the recording on again.
func (m *Module) Allow(f func() bool) { m.allowed.Store(&f) }

func (m *Module) allow() bool {
	f := m.allowed.Load()
	return f == nil || (*f)()
}

// On tells whether the module is recording.
func (m *Module) On() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.on
}

// Live opens a live view: the last rows, from the oldest, and the channel of
// the new ones, closed when the module turns off. It shows every request of
// the recorded devices, also those that the «only problems» mode does not save.
// ok is false when off or with too many views; end must be called at the end.
func (m *Module) Live() (last []Entry, rows <-chan Entry, end func(), ok bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.on || m.closed || len(m.live) >= maxLive {
		return nil, nil, nil, false
	}
	c := make(chan Entry, maxQueue)
	if m.live == nil {
		m.live = map[chan Entry]bool{}
	}
	m.live[c] = true
	return slices.Clone(m.recent), c, func() {
		m.mu.Lock()
		defer m.mu.Unlock()
		if m.live[c] {
			delete(m.live, c)
			close(c)
		}
	}, true
}

// CloseLive ends the live views for good: the program is stopping.
func (m *Module) CloseLive() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.closed = true
	m.endLiveLocked()
}

func (m *Module) endLiveLocked() {
	for c := range m.live {
		delete(m.live, c)
		close(c)
	}
	m.recent = nil
}

func (m *Module) showLocked(e Entry) {
	if len(m.recent) >= 2*maxRecent {
		m.recent = append(m.recent[:0], m.recent[len(m.recent)-maxRecent:]...)
	}
	m.recent = append(m.recent, e)
	for c := range m.live {
		select {
		case c <- e:
		default:
		}
	}
}

// Match: the same filter as Search, for a row in memory.
func (f *Filter) Match(e *Entry) bool {
	if !f.From.IsZero() && e.At.Before(f.From) || !f.To.IsZero() && !e.At.Before(f.To) ||
		f.Device != nil && *f.Device != e.Device || f.IP.IsValid() && f.IP.Unmap() != e.IP ||
		f.Contains != "" && !strings.Contains(e.Name, strings.ToLower(f.Contains)) ||
		f.Type != 0 && f.Type != e.Type || f.Class != 0 && f.Class != e.Class || f.Proto != "" && f.Proto != e.Proto ||
		f.RCode != nil && (*f.RCode != e.RCode || e.From == "") || f.Blocked != nil && *f.Blocked != e.Blocked ||
		f.Problems && !e.problem() {
		return false
	}
	if d, sub := strings.CutPrefix(f.Domain, "*."); f.Domain != "" {
		d = clean(d)
		return e.Name == d || sub && strings.HasSuffix(e.Name, "."+d)
	}
	return true
}

// Today: the current day in the time zone of the panel.
func (m *Module) Today() time.Time {
	n := m.now().In(m.loc())
	return time.Date(n.Year(), n.Month(), n.Day(), 0, 0, 0, 0, n.Location())
}

// Merge: the requests of one day with the repeated ones in a single row, from
// the most repeated: how many, the first and the last time. The other data are
// those of the last one.
func (m *Module) Merge(day time.Time, f Filter, skip, n int) ([]Row, error) {
	if err := m.Flush(); err != nil {
		return nil, err
	}
	fs, err := m.files()
	if err != nil {
		return nil, err
	}
	name := day.Format(dayLayout)
	for _, x := range fs {
		if x.day != name {
			continue
		}
		where, args := f.sql()
		return readFile(x.path, `SELECT q.id,max(q.ts),q.dev,q.ip,d.name,q.qtype,q.qclass,q.proto,q.blocked,q.why,q.src,q.rcode,q.ms,q.answer,count(*),min(q.ts)
FROM q JOIN d ON d.id=q.dom WHERE `+where+` GROUP BY q.dev,q.ip,q.dom,q.qtype,q.blocked,q.why,q.src,q.rcode
ORDER BY 15 DESC,2 DESC,1 DESC LIMIT ? OFFSET ?`, append(args, n, skip))
	}
	return nil, nil
}
