// Package health checks every minute that nodusDNS works (dnsdist,
// Recursor, Internet, statistics, lists, certificate, disk, backup) and
// sends an alert when something breaks and when it is fine again.
package health

import (
	"context"
	"fmt"
	"log"
	"strings"
	"sync"
	"syscall"
	"time"

	"nodusdns/internal/i18n"
	"nodusdns/internal/notify"
	"nodusdns/internal/store"
)

// Check is the result of a check.
type Check struct {
	ID     string
	Name   string
	OK     bool
	Warn   bool   // minor problem (no alerts if notifications are only for failures)
	Detail string // what was seen; empty and OK = nothing to show
	Since  time.Time
}

// Probe runs a check: ok, warning (minor), detail.
type Probe struct {
	ID, Name string
	Run      func(ctx context.Context) (ok, warn bool, detail string)
}

type Manager struct {
	Store  *store.Store
	Probes []Probe
	Notify *notify.Notifier

	mu       sync.Mutex
	checks   map[string]*Check
	fails    map[string]int   // consecutive failures
	alerted  map[string]alert // last alert per check
	lastRun  time.Time
	interval time.Duration
	started  time.Time // nodusDNS start (grace period)
	now      func() time.Time
}

// StartGrace: in the first minutes after start a failure is "starting" (yellow),
// it does not count for alerts: after a machine restart Recursor and dnsdist
// take a few seconds to be ready.
const StartGrace = 3 * time.Minute

func New(db *store.Store, n *notify.Notifier) *Manager {
	return &Manager{Store: db, Notify: n, checks: map[string]*Check{}, fails: map[string]int{},
		alerted: map[string]alert{}, interval: time.Minute, started: time.Now(), now: time.Now}
}

func (m *Manager) Add(id, name string, run func(ctx context.Context) (bool, bool, string)) {
	m.Probes = append(m.Probes, Probe{ID: id, Name: name, Run: run})
}

// Checks: the current state, in the order of the checks. The ones that are fine
// and have nothing to say are left out.
func (m *Manager) Checks() ([]Check, time.Time) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []Check
	for _, p := range m.Probes {
		if c, ok := m.checks[p.ID]; ok && (!c.OK || c.Detail != "") {
			out = append(out, *c)
		}
	}
	return out, m.lastRun
}

// Problems: only the ones that fail.
func (m *Manager) Problems() []Check {
	all, _ := m.Checks()
	var out []Check
	for _, c := range all {
		if !c.OK {
			out = append(out, c)
		}
	}
	return out
}

func (m *Manager) Run(ctx context.Context) {
	// first check almost at once: in the first minutes there is the grace period
	t := time.NewTimer(3 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		m.RunOnce(ctx)
		t.Reset(m.interval)
	}
}

// A failure becomes an alert after 2 checks in a row (avoids false alarms
// from restarts). If it stays, I remind it every 24 hours, things only to check
// every 7 days; if it gets worse into a failure, the alert goes out at once.
const (
	failsToAlert = 2
	remindDown   = 24 * time.Hour
	remindWarn   = 7 * 24 * time.Hour
)

// alert: the last alert sent for a check.
type alert struct {
	at   time.Time
	warn bool
}

func (m *Manager) RunOnce(ctx context.Context) {
	now := m.now()
	starting := now.Sub(m.started) < StartGrace
	type res struct {
		p        Probe
		ok, warn bool
		detail   string
	}
	results := make([]res, len(m.Probes))
	var wg sync.WaitGroup
	for i, p := range m.Probes {
		wg.Add(1)
		go func() {
			defer wg.Done()
			cctx, cancel := context.WithTimeout(ctx, 15*time.Second)
			defer cancel()
			ok, warn, d := p.Run(cctx)
			results[i] = res{p, ok, warn, d}
		}()
	}
	wg.Wait()

	msgs := map[string][]func(lang string) string{} // per alert type
	add := func(kind, icon, name, detail string) {
		msgs[kind] = append(msgs[kind], func(lang string) string {
			return icon + i18n.T(lang, name) + ": " + i18n.T(lang, detail)
		})
	}
	m.mu.Lock()
	for _, r := range results {
		c := m.checks[r.p.ID]
		if c == nil {
			c = &Check{ID: r.p.ID, Name: r.p.Name, OK: true, Since: now}
			m.checks[r.p.ID] = c
		}
		if r.ok {
			m.fails[r.p.ID] = 0
			if !c.OK {
				c.Since = now
				if _, was := m.alerted[r.p.ID]; was {
					add(notify.Fixed, "✅ ", r.p.Name, i18n.N("back to normal"))
					delete(m.alerted, r.p.ID)
				}
			}
			c.OK, c.Warn, c.Detail = true, false, r.detail
			continue
		}
		if c.OK {
			c.Since = now
		}
		if starting {
			c.OK, c.Warn, c.Detail = false, true, "starting: "+r.detail
			continue
		}
		c.OK, c.Warn, c.Detail = false, r.warn, r.detail
		m.fails[r.p.ID]++
		last, was := m.alerted[r.p.ID]
		kind, icon, every := notify.Down, "🔴 ", remindDown
		if r.warn {
			kind, icon, every = notify.Warn, "🟡 ", remindWarn
		}
		if m.fails[r.p.ID] >= failsToAlert && (!was || last.warn && !r.warn || now.Sub(last.at) >= every) {
			add(kind, icon, r.p.Name, r.detail)
			m.alerted[r.p.ID] = alert{now, r.warn}
		}
	}
	m.lastRun = now
	m.mu.Unlock()

	if m.Notify == nil {
		return
	}
	for _, kind := range []string{notify.Down, notify.Warn, notify.Fixed} {
		if len(msgs[kind]) > 0 {
			text := func(lang, sep string) string {
				var out []string
				for _, line := range msgs[kind] {
					out = append(out, line(lang))
				}
				return strings.Join(out, sep)
			}
			log.Printf("health: %s", text(i18n.Base, " · "))
			m.Notify.Log(ctx, kind, text(m.Notify.Lang(), "\n"))
		}
	}
}

// DiskFree: free space in the data folder.
func DiskFree(path string) (free, total uint64, err error) {
	var st syscall.Statfs_t
	if err := syscall.Statfs(path, &st); err != nil {
		return 0, 0, err
	}
	return st.Bavail * uint64(st.Bsize), st.Blocks * uint64(st.Bsize), nil
}

// HumanBytes: 1.2 GB.
func HumanBytes(n uint64) string {
	switch {
	case n >= 1<<30:
		return fmt.Sprintf("%.1f GB", float64(n)/(1<<30))
	case n >= 1<<20:
		return fmt.Sprintf("%d MB", n>>20)
	}
	return fmt.Sprintf("%d kB", n>>10)
}

// Ago: "3 hours ago".
func Ago(d time.Duration) string {
	switch {
	case d < 2*time.Minute:
		return "now"
	case d < 2*time.Hour:
		return fmt.Sprintf("%d minutes ago", int(d.Minutes()))
	case d < 48*time.Hour:
		return fmt.Sprintf("%d hours ago", int(d.Hours()))
	}
	return fmt.Sprintf("%d days ago", int(d.Hours()/24))
}
