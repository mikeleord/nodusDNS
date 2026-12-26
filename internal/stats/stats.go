// Package stats keeps the aggregated counters in memory.
// No IPs, no time for single queries. The totals of the day and of each half
// hour go to disk (how many queries and how many blocked), and so do the daily
// totals of the request types. The domain rankings only if the administrator
// turns it on (see rank.go): otherwise they start again from zero after a restart.
package stats

import (
	"context"
	"errors"
	"log"
	"sort"
	"strings"
	"sync"
	"time"

	"nodusdns/internal/store"
)

type Stats struct {
	mu         sync.Mutex
	started    time.Time
	total      uint64
	blocked    uint64
	byType     *Rank
	domains    *Rank
	blockedDom *Rank
	disk       *RankDisk
	other      uint64 // queries on domains beyond the limit of a day
	// trend of the last 24 hours in 30-minute slots (totals only)
	slots [slotCount]slot
}

const (
	slotLen   = 30 * time.Minute
	slotCount = 48
)

type slot struct {
	start          int64 // start of the slot (unix), 0 = empty
	total, blocked uint64
}

func (s *Stats) slotFor(now time.Time) *slot {
	st := now.Truncate(slotLen).Unix()
	sl := &s.slots[(st/int64(slotLen.Seconds()))%slotCount]
	if sl.start != st {
		*sl = slot{start: st}
	}
	return sl
}

func New(maxDomains int) *Stats {
	return &Stats{
		started:    time.Now(),
		byType:     NewRank(store.RankType, 100, 0),
		domains:    NewRank(store.RankDomain, maxDomains, rankKeep),
		blockedDom: NewRank(store.RankBlocked, maxDomains, rankKeep),
	}
}

// Keep makes the rankings survive a restart: the request types always, the
// domains only if domains is true. To be called before the first query.
func (s *Stats) Keep(d *RankDisk, domains bool) {
	s.disk = d
	d.Attach(s.byType, true)
	d.Attach(s.domains, domains)
	d.Attach(s.blockedDom, domains)
}

// SaveDomains: whether to save the domain rankings too; turned off, they are
// deleted from the disk and stay in memory.
func (s *Stats) SaveDomains(on bool) error {
	return errors.Join(s.disk.Set(s.domains, on), s.disk.Set(s.blockedDom, on))
}

// AddQuery records a query. blocked=true if dnsdist blocked it.
func (s *Stats) AddQuery(qname string, qtype uint32, blocked bool) {
	name := strings.TrimSuffix(strings.ToLower(qname), ".")
	if name == "" {
		name = "."
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	sl := s.slotFor(time.Now())
	sl.total++
	if blocked {
		sl.blocked++
		s.blocked++
		s.inc(s.blockedDom, name)
		return
	}
	s.total++
	s.byType.Add(TypeName(qtype))
	s.inc(s.domains, name)
}

// Reclassify: a query already counted as allowed was blocked
// by looking at the answer (alias to a blocked domain or DNS rebinding).
func (s *Stats) Reclassify(qname string, qtype uint32) {
	name := strings.TrimSuffix(strings.ToLower(qname), ".")
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.total > 0 {
		s.total--
	}
	s.byType.Sub(TypeName(qtype))
	s.domains.Sub(name)
	s.slotFor(time.Now()).blocked++
	s.blocked++
	s.inc(s.blockedDom, name)
}

func (s *Stats) inc(r *Rank, k string) {
	if !r.Add(k) {
		s.other++
	}
}

type Count struct {
	Name  string `json:"name"`
	Count uint64 `json:"count"`
}

// Snapshot: counters since start; the rankings are those of the last 30 days.
type Snapshot struct {
	Since      time.Time `json:"since"`
	Total      uint64    `json:"total"`
	Blocked    uint64    `json:"blocked"`
	BlockedPct float64   `json:"blocked_pct"`
	ByType     []Count   `json:"by_type"`
	TopDomains []Count   `json:"top_domains"`
	TopBlocked []Count   `json:"top_blocked"`
	OverLimit  uint64    `json:"over_limit"`
	All        uint64    `json:"all"`
	Series     []Point   `json:"series"`
	SeriesMax  uint64    `json:"series_max"`
}

// Point: a 30-minute slot (Total includes the blocked ones).
type Point struct {
	Start   time.Time `json:"start"`
	Total   uint64    `json:"total"`
	Blocked uint64    `json:"blocked"`
}

func (s *Stats) Snapshot(top int) Snapshot {
	types, domains, blocked := s.byType.Top(0), s.domains.Top(top), s.blockedDom.Top(top)
	s.mu.Lock()
	defer s.mu.Unlock()
	snap := Snapshot{
		Since:      s.started,
		Total:      s.total,
		Blocked:    s.blocked,
		ByType:     types,
		TopDomains: domains,
		TopBlocked: blocked,
		OverLimit:  s.other,
	}
	now := time.Now().Truncate(slotLen)
	for i := slotCount - 1; i >= 0; i-- {
		t := now.Add(-time.Duration(i) * slotLen)
		p := Point{Start: t}
		sl := s.slots[(t.Unix()/int64(slotLen.Seconds()))%slotCount]
		if sl.start == t.Unix() {
			p.Total, p.Blocked = sl.total, sl.blocked
		}
		if p.Total > snap.SeriesMax {
			snap.SeriesMax = p.Total
		}
		snap.Series = append(snap.Series, p)
	}
	snap.All = s.total + s.blocked
	if all := s.total + s.blocked; all > 0 {
		snap.BlockedPct = float64(s.blocked) * 100 / float64(all)
	}
	return snap
}

func topN(m map[string]uint64, n int) []Count {
	out := make([]Count, 0, len(m))
	for k, v := range m {
		out = append(out, Count{k, v})
	}
	return first(out, n)
}

// first sorts and keeps the first n (0 = all).
func first(out []Count, n int) []Count {
	sort.Slice(out, func(i, j int) bool {
		if out[i].Count != out[j].Count {
			return out[i].Count > out[j].Count
		}
		return out[i].Name < out[j].Name
	})
	if n > 0 && len(out) > n {
		out = out[:n]
	}
	return out
}

var typeNames = map[uint32]string{
	1: "A", 2: "NS", 5: "CNAME", 6: "SOA", 12: "PTR", 15: "MX", 16: "TXT",
	28: "AAAA", 33: "SRV", 43: "DS", 48: "DNSKEY", 64: "SVCB", 65: "HTTPS", 255: "ANY",
}

func TypeName(t uint32) string {
	if n, ok := typeNames[t]; ok {
		return n
	}
	return "other"
}

// Totals: total and blocked queries since start (they always grow).
func (s *Stats) Totals() (all, blocked uint64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.total + s.blocked, s.blocked
}

// Load puts back into the 24-hour chart the totals saved before the restart.
func (s *Stats) Load(ps []Point) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, p := range ps {
		st := p.Start.Unix()
		if st <= 0 || st%int64(slotLen.Seconds()) != 0 {
			continue
		}
		if sl := &s.slots[(st/int64(slotLen.Seconds()))%slotCount]; st > sl.start {
			*sl = slot{start: st, total: p.Total, blocked: p.Blocked}
		}
	}
}

// recent: the current half hour and the previous one, the only ones that may
// have changed since the last save (which is every minute).
func (s *Stats) recent(now time.Time) []Point {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []Point
	for _, t := range []time.Time{now.Truncate(slotLen).Add(-slotLen), now.Truncate(slotLen)} {
		if sl := s.slots[(t.Unix()/int64(slotLen.Seconds()))%slotCount]; sl.start == t.Unix() {
			out = append(out, Point{Start: t, Total: sl.total, Blocked: sl.blocked})
		}
	}
	return out
}

// PersistDaily adds the new queries to the current day every minute and
// saves the half-hour totals (numbers only), and one last time on shutdown.
// Closes done at the end.
func (s *Stats) PersistDaily(ctx context.Context, add func(day string, all, blocked int64) error, slots func([]Point) error, done chan<- struct{}) {
	defer close(done)
	var lastAll, lastBlocked uint64
	flush := func() {
		all, blocked := s.Totals()
		da, db := int64(all-lastAll), int64(blocked-lastBlocked)
		if da == 0 && db == 0 {
			return
		}
		if err := add(time.Now().Format("2006-01-02"), da, db); err != nil {
			log.Printf("daily statistics: %v", err)
			return
		}
		lastAll, lastBlocked = all, blocked
		if err := slots(s.recent(time.Now())); err != nil {
			log.Printf("24-hour chart: %v", err)
		}
	}
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			flush()
			return
		case <-t.C:
			flush()
		}
	}
}
