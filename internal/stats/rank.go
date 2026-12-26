package stats

import (
	"context"
	"log"
	"sync"
	"time"

	"nodusdns/internal/store"
)

const (
	// RankDays: the rankings cover today and the days before, 30 in all.
	RankDays = 30
	// rankKeep: names kept of each finished day (the first ones).
	rankKeep = 1000
	dayFmt   = "2006-01-02"
	// DomainsSetting: "1" = the domain rankings go to disk too (default no).
	DomainsSetting = "rank_domains"
)

// Rank is a ranking of the last 30 days, with one total per name and day.
// It counts in memory; with a RankDisk it also survives a restart.
type Rank struct {
	kind string
	max  int // different names in a day; beyond, they are not listed
	keep int // names kept of a finished day, 0 = all

	mu       sync.Mutex
	now      func() time.Time
	from, to time.Time // the current day
	day      string
	cur      map[string]uint64            // days[day]
	past     map[string]uint64            // sum of the other days
	days     map[string]map[string]uint64 // all
	save     bool                         // on disk too
	dirty    map[string]struct{}          // names of today to write
	full     map[string]struct{}          // other days to write again in full
}

func NewRank(kind string, max, keep int) *Rank {
	return &Rank{kind: kind, max: max, keep: keep, now: time.Now, past: map[string]uint64{},
		days: map[string]map[string]uint64{}, dirty: map[string]struct{}{}, full: map[string]struct{}{}}
}

// Add counts a query. false = too many names today, not listed.
func (r *Rank) Add(name string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.roll()
	if _, ok := r.cur[name]; !ok && len(r.cur) >= r.max {
		return false
	}
	r.cur[name]++
	r.touch(name)
	return true
}

// Sub takes back a query counted a moment ago.
func (r *Rank) Sub(name string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.roll()
	switch n := r.cur[name]; {
	case n == 0:
		return // counted before midnight, or beyond the limit
	case n == 1:
		delete(r.cur, name)
	default:
		r.cur[name]--
	}
	r.touch(name)
}

func (r *Rank) touch(name string) {
	if r.save {
		r.dirty[name] = struct{}{}
	}
}

// roll changes day when needed. With r.mu held.
func (r *Rank) roll() {
	now := r.now()
	if r.cur != nil && !now.Before(r.from) && now.Before(r.to) {
		return
	}
	if r.save && len(r.dirty) > 0 {
		r.full[r.day] = struct{}{}
	}
	clear(r.dirty)
	y, m, d := now.Date()
	r.from = time.Date(y, m, d, 0, 0, 0, 0, now.Location())
	r.to = time.Date(y, m, d+1, 0, 0, 0, 0, now.Location())
	r.day = r.from.Format(dayFmt)
	if r.days[r.day] == nil {
		r.days[r.day] = map[string]uint64{}
	}
	r.cur = r.days[r.day]
	first := oldest(now)
	clear(r.past)
	for day, names := range r.days {
		if day < first {
			delete(r.days, day)
			delete(r.full, day)
			continue
		}
		// a later day: the clock was wrong. It is kept, but not counted
		if day >= r.day {
			continue
		}
		if r.keep > 0 && len(names) > r.keep {
			names = map[string]uint64{}
			for _, c := range topN(r.days[day], r.keep) {
				names[c.Name] = c.Count
			}
			r.days[day] = names
			if r.save {
				r.full[day] = struct{}{}
			}
		}
		for k, n := range names {
			r.past[k] += n
		}
	}
}

// oldest: the first day of the window.
func oldest(now time.Time) string { return now.AddDate(0, 0, 1-RankDays).Format(dayFmt) }

// Top: the first n names of the last 30 days (0 = all).
func (r *Rank) Top(n int) []Count {
	r.mu.Lock()
	r.roll()
	all := make([]Count, 0, len(r.cur)+len(r.past))
	for k, v := range r.cur {
		all = append(all, Count{k, v + r.past[k]})
	}
	for k, v := range r.past {
		if _, ok := r.cur[k]; !ok {
			all = append(all, Count{k, v})
		}
	}
	r.mu.Unlock() // sorting does not hold up the queries
	return first(all, n)
}

// forget removes a name from every day; "" = everything.
func (r *Rank) forget(name string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if name == "" {
		r.cur, r.days = nil, map[string]map[string]uint64{}
		clear(r.past)
		clear(r.dirty)
		clear(r.full)
		return
	}
	for _, names := range r.days {
		delete(names, name)
	}
	delete(r.past, name)
	delete(r.dirty, name)
}

// setSave: whether to write to disk; turned on, what is in memory is written too.
func (r *Rank) setSave(on bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if on == r.save {
		return
	}
	r.roll()
	r.save = on
	clear(r.dirty)
	clear(r.full)
	if on {
		for day := range r.days {
			r.full[day] = struct{}{}
		}
	}
}

// load puts back the saved days, before the first query.
func (r *Rank) load(rows []store.RankRow) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, x := range rows {
		if r.days[x.Day] == nil {
			r.days[x.Day] = map[string]uint64{}
		}
		r.days[x.Day][x.Name] += x.N
	}
	r.save, r.cur = true, nil
	r.roll()
}

// pending: what is to be written; given back with undo if it was not.
func (r *Rank) pending() (rows []store.RankRow, full []store.RankDay, undo func()) {
	r.mu.Lock()
	defer r.mu.Unlock()
	undo = func() {}
	if !r.save {
		return
	}
	r.roll()
	dirty, days := r.dirty, r.full
	r.dirty, r.full = map[string]struct{}{}, map[string]struct{}{}
	day := r.day
	for d := range days {
		full = append(full, store.RankDay{Day: d, Kind: r.kind})
		for k, n := range r.days[d] {
			rows = append(rows, store.RankRow{Day: d, Kind: r.kind, Name: k, N: n})
		}
	}
	if _, ok := days[day]; !ok {
		for k := range dirty {
			rows = append(rows, store.RankRow{Day: day, Kind: r.kind, Name: k, N: r.cur[k]})
		}
	}
	undo = func() {
		r.mu.Lock()
		defer r.mu.Unlock()
		for d := range days {
			r.full[d] = struct{}{}
		}
		if r.day != day && len(dirty) > 0 {
			r.full[day] = struct{}{}
			return
		}
		for k := range dirty {
			r.dirty[k] = struct{}{}
		}
	}
	return
}

// RankDisk saves the rankings every minute and on shutdown. Without a
// database (nil) the rankings stay in memory.
type RankDisk struct {
	db    *store.Store
	mu    sync.Mutex // one write or deletion at a time
	ranks []*Rank
	saved []store.RankRow // read at start, until each ranking takes its own
}

// NewRankDisk reads the saved rankings.
func NewRankDisk(db *store.Store) *RankDisk {
	d := &RankDisk{db: db}
	var err error
	if d.saved, err = db.Rankings(); err != nil {
		log.Printf("rankings: %v", err)
	}
	return d
}

// Attach links a ranking: with on it takes back the saved totals, otherwise
// those left on disk are deleted.
func (d *RankDisk) Attach(r *Rank, on bool) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.ranks = append(d.ranks, r)
	var mine, others []store.RankRow
	for _, x := range d.saved {
		if x.Kind == r.kind {
			mine = append(mine, x)
		} else {
			others = append(others, x)
		}
	}
	d.saved = others
	if on {
		r.load(mine)
	} else if err := d.db.DeleteRanking(r.kind, ""); err != nil {
		log.Printf("rankings: %v", err)
	}
}

// Set turns the saving of a ranking on or off; off, it is deleted from the
// disk right away.
func (d *RankDisk) Set(r *Rank, on bool) error {
	if d == nil {
		return nil
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	r.setSave(on)
	if on {
		return d.flush()
	}
	return d.db.DeleteRanking(r.kind, "")
}

// Forget removes a name from a ranking, in memory and on disk; "" = all.
func (d *RankDisk) Forget(r *Rank, name string) error {
	if d == nil {
		r.forget(name)
		return nil
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	r.forget(name)
	return d.db.DeleteRanking(r.kind, name)
}

// Flush writes what changed.
func (d *RankDisk) Flush() error {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.flush()
}

func (d *RankDisk) flush() error {
	var rows []store.RankRow
	var full []store.RankDay
	var undo []func()
	for _, r := range d.ranks {
		a, b, u := r.pending()
		rows, full, undo = append(rows, a...), append(full, b...), append(undo, u)
	}
	if len(rows) == 0 && len(full) == 0 {
		return nil
	}
	err := d.db.SaveRankings(rows, full, oldest(time.Now()))
	if err != nil {
		for _, u := range undo {
			u()
		}
	}
	return err
}

// Run writes every minute, and one last time on shutdown. Closes done at the end.
func (d *RankDisk) Run(ctx context.Context, done chan<- struct{}) {
	defer close(done)
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	for {
		stop := false
		select {
		case <-ctx.Done():
			stop = true
		case <-t.C:
		}
		if err := d.Flush(); err != nil {
			log.Printf("rankings: %v", err)
		}
		if stop {
			return
		}
	}
}
