// Package watch: «no queries for N hours» alert for the followed
// devices (children and teenagers).
//
// A device that asks the DNS nothing for many hours has been off for long,
// is away from home, or someone changed its DNS to get around the filters.
// For followed devices only the time of the last query is kept: never the
// domains, and the addresses of the other devices are not looked at.
package watch

import (
	"context"
	"log"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"nodusdns/internal/i18n"
	"nodusdns/internal/notify"
	"nodusdns/internal/store"
)

// Manager: followed devices, last query and alerts.
type Manager struct {
	St   *store.Store
	Send func(ctx context.Context, kind, text string) error // channels of Settings › Alerts
	Lang func() string                                      // language of the alerts; nil = English
	Now  func() time.Time

	ips  atomic.Pointer[map[netip.Addr]int64] // address -> id (only enabled ones)
	devs atomic.Pointer[map[int64]int64]      // device of the list -> id (only enabled ones)
	mu   sync.Mutex
	seen map[int64]time.Time // last queries not yet saved
}

func New(st *store.Store, send func(ctx context.Context, kind, text string) error) *Manager {
	m := &Manager{St: st, Send: send, Now: time.Now, seen: map[int64]time.Time{}}
	if err := m.Reload(); err != nil {
		log.Printf("watched devices: %v", err)
	}
	return m
}

// Reload rereads the list (after every change from the page).
func (m *Manager) Reload() error {
	devs, err := m.St.WatchDevices()
	if err != nil {
		return err
	}
	ips, list := map[netip.Addr]int64{}, map[int64]int64{}
	for _, d := range devs {
		if d.Device != 0 {
			if d.Enabled {
				list[d.Device] = d.ID
			}
		} else if a, err := netip.ParseAddr(d.IP); err == nil && d.Enabled {
			ips[a.Unmap()] = d.ID
		}
	}
	m.ips.Store(&ips)
	m.devs.Store(&list)
	return nil
}

// Seen: a DNS query arrived from from (4 or 16 bytes); dev = device of the list
// recognised by dnsdist by ID, MAC or address (0 = none). Called for every
// query: if it is not of a followed device it does nothing.
func (m *Manager) Seen(from []byte, dev int64) {
	if p := m.devs.Load(); p != nil && dev != 0 {
		if id, ok := (*p)[dev]; ok {
			m.mark(id)
		}
	}
	p := m.ips.Load()
	if p == nil || len(*p) == 0 || len(from) == 0 {
		return
	}
	a, ok := netip.AddrFromSlice(from)
	if !ok {
		return
	}
	id, ok := (*p)[a.Unmap()]
	if !ok {
		return
	}
	m.mark(id)
}

func (m *Manager) mark(id int64) {
	now := m.Now()
	m.mu.Lock()
	m.seen[id] = now
	m.mu.Unlock()
}

// Known: the address belongs to a followed device.
func (m *Manager) Known(a netip.Addr) bool {
	p := m.ips.Load()
	if p == nil {
		return false
	}
	_, ok := (*p)[a.Unmap()]
	return ok
}

// Flush saves the last queries in the database.
func (m *Manager) Flush() {
	m.mu.Lock()
	seen := m.seen
	m.seen = map[int64]time.Time{}
	m.mu.Unlock()
	for id, t := range seen {
		if err := m.St.SetWatchSeen(id, t); err != nil {
			log.Printf("watched devices: %v", err)
		}
	}
}

// KindName: the device type as it appears in alerts.
func KindName(kind string) i18n.Msg {
	if kind == store.KindTeen {
		return i18n.M("teen")
	}
	return i18n.M("child")
}

// Threshold: threshold of the device (its own or the default one).
func Threshold(d store.WatchDevice, def int) time.Duration {
	h := d.Hours
	if h <= 0 {
		h = def
	}
	return time.Duration(h) * time.Hour
}

// Check: alerts for devices silent beyond the threshold and when
// they come back. Returns the texts sent (for tests).
func (m *Manager) Check(ctx context.Context) []string {
	m.Flush()
	devs, err := m.St.WatchDevices()
	if err != nil {
		log.Printf("watched devices: %v", err)
		return nil
	}
	def := m.St.WatchHours()
	now := m.Now()
	var sent []string
	for _, d := range devs {
		if !d.Enabled || d.Off {
			continue
		}
		th := Threshold(d, def)
		base := d.LastSeen
		if base.IsZero() {
			base = d.Created // never seen: count from when it was added
		}
		silent := now.Sub(base) >= th
		var say i18n.Msg
		kind := notify.Silent
		switch {
		case silent && !d.Alerted:
			say = i18n.M("⚠️ %s (%s) has made no DNS requests for more than %d hours. It may be off or away from home, or its DNS was changed to get around the filters.",
				d.Name, KindName(d.Kind), int(th.Hours()))
		case !silent && d.Alerted:
			kind = notify.Back
			say = i18n.M("✅ %s (%s) is making DNS requests again.", d.Name, KindName(d.Kind))
		default:
			continue
		}
		// the state changes anyway: the page shows the alert even without channels
		if err := m.St.SetWatchAlerted(d.ID, silent); err != nil {
			log.Printf("watched devices: %v", err)
			continue
		}
		text := say.In(i18n.Base)
		log.Printf("watched devices: %s", text)
		sent = append(sent, text)
		if m.Send != nil {
			if m.Lang != nil {
				text = say.In(m.Lang())
			}
			if err := m.Send(ctx, kind, text); err != nil {
				log.Printf("watched devices: alert not sent: %v", err)
			}
		}
	}
	return sent
}

// Run: every minute saves the last queries and checks the thresholds.
func (m *Manager) Run(ctx context.Context) {
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			m.Flush()
			return
		case <-t.C:
			m.Check(ctx)
		}
	}
}
