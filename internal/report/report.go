// Package report: traffic anomalies and periodic report. It uses only the saved
// totals (queries and blocked per half hour and per day): no domains,
// no addresses.
package report

import (
	"context"
	"fmt"
	"log"
	"strconv"
	"strings"
	"time"

	"nodusdns/internal/health"
	"nodusdns/internal/notify"
	"nodusdns/internal/store"
)

type Manager struct {
	St      *store.Store
	Notify  *notify.Notifier
	Health  *health.Manager
	Clients func() (all, unknown int) // clients of the last 24 hours
	Now     func() time.Time

	started time.Time
	slot    int64 // last half hour checked
}

func New(st *store.Store, n *notify.Notifier, hm *health.Manager, clients func() (int, int)) *Manager {
	return &Manager{St: st, Notify: n, Health: hm, Clients: clients, Now: time.Now, started: time.Now()}
}

// Run: every minute it checks whether the report is due and whether a half hour has ended.
func (m *Manager) Run(ctx context.Context) {
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			m.tick(ctx)
		}
	}
}

func (m *Manager) tick(ctx context.Context) {
	now := m.Now()
	// two minutes of wait: the half hour just ended must already be saved
	if s := now.Add(-2 * time.Minute).Truncate(slotLen).Unix(); s != m.slot {
		m.slot = s
		if text := m.anomalies(now); text != "" {
			log.Printf("anomalies: %s", strings.ReplaceAll(text, "\n", " · "))
			m.Notify.Log(ctx, notify.Anomaly, text)
		}
	}
	rc := m.Notify.Conf().ReportConf()
	at, ok := lastDue(rc, now)
	if !ok {
		return
	}
	last, _ := strconv.ParseInt(m.St.Setting("report_last", "0"), 10, 64)
	if last >= at.Unix() {
		return
	}
	// marked anyway: what does not go out stays in the alert queue
	if err := m.St.SetSetting("report_last", strconv.FormatInt(now.Unix(), 10)); err != nil {
		log.Printf("report: %v", err)
		return
	}
	if last == 0 {
		return // first time: start from the next due time
	}
	m.Notify.Log(ctx, notify.Report, m.Text(rc.Every))
}

// lastDue: the last due time of the report already passed.
func lastDue(rc notify.ReportConf, now time.Time) (time.Time, bool) {
	y, mo, d := now.Date()
	at := func(back int) time.Time { return time.Date(y, mo, d-back, rc.Hour, 0, 0, 0, now.Location()) }
	switch rc.Every {
	case notify.Daily:
		if t := at(0); !t.After(now) {
			return t, true
		}
		return at(1), true
	case notify.Weekly:
		back := (int(now.Weekday()) + 6) % 7 // days since Monday
		if t := at(back); !t.After(now) {
			return t, true
		}
		return at(back + 7), true
	case notify.Monthly:
		t := time.Date(y, mo, 1, rc.Hour, 0, 0, 0, now.Location())
		if t.After(now) {
			t = time.Date(y, mo-1, 1, rc.Hour, 0, 0, 0, now.Location())
		}
		return t, true
	}
	return time.Time{}, false
}

// ---- report ----

type total struct{ all, blocked, days int64 }

// Text: the report of the last complete days, compared with the ones before.
func (m *Manager) Text(every string) string {
	now := m.Now()
	day := func(back int) time.Time {
		return time.Date(now.Year(), now.Month(), now.Day()-back, 0, 0, 0, 0, now.Location())
	}
	from, prev, to := day(7), day(14), day(0)
	name, than := "Weekly report", "compared with the week before"
	switch every {
	case notify.Daily:
		from, prev = day(1), day(2)
		name, than = "Daily report", "compared with the day before"
	case notify.Monthly:
		to = time.Date(now.Year(), now.Month(), 1, 0, 0, 0, 0, now.Location())
		from, prev = to.AddDate(0, -1, 0), to.AddDate(0, -2, 0)
		name, than = "Monthly report", "compared with the month before"
	}
	rows, err := m.St.Daily(70)
	if err != nil {
		log.Printf("report: %v", err)
	}
	var cur, old total
	var top store.Day
	for _, r := range rows {
		d, err := time.ParseInLocation("2006-01-02", r.Day, now.Location())
		if err != nil || d.Before(prev) || !d.Before(to) {
			continue
		}
		t := &cur
		if d.Before(from) {
			t = &old
		} else if r.Queries > top.Queries {
			top = r
		}
		t.all, t.blocked, t.days = t.all+r.Queries, t.blocked+r.Blocked, t.days+1
	}
	var b strings.Builder
	line := func(f string, a ...any) { fmt.Fprintf(&b, f+"\n", a...) }
	last := to.AddDate(0, 0, -1)
	if from.Equal(last) {
		line("📊 %s: %s", name, from.Format("02/01/2006"))
	} else {
		line("📊 %s: from %s to %s", name, from.Format("02/01"), last.Format("02/01/2006"))
	}
	if cur.days == 0 {
		line("No requests recorded in this period.")
	} else {
		line("Requests: %s%s", thousands(cur.all), versus(cur.all, old.all, old.days >= cur.days, than))
		line("Blocked: %s (%s)%s", thousands(cur.blocked), percent(cur.blocked, cur.all), versus(cur.blocked, old.blocked, old.days >= cur.days, than))
		if every != notify.Daily {
			d, _ := time.Parse("2006-01-02", top.Day)
			line("Busiest day: %s (%s)", d.Format("02/01"), thousands(top.Queries))
		}
	}
	if m.Clients != nil {
		all, unknown := m.Clients()
		line("Clients in the last 24 hours: %d, of which %d unrecognised", all, unknown)
	}
	devs, _ := m.St.WatchDevices()
	var on int
	var quiet []string
	for _, d := range devs {
		if d.Enabled {
			on++
			if d.Alerted {
				quiet = append(quiet, d.Name)
			}
		}
	}
	switch {
	case len(quiet) > 0:
		line("⚠️ Watched devices silent now: %s", strings.Join(quiet, ", "))
	case on > 0:
		line("Watched devices: all active (%d)", on)
	}
	if m.Health != nil {
		checks, _ := m.Health.Checks()
		ok := true
		for _, c := range checks {
			if !c.OK {
				ok = false
				line("🟡 To fix: %s, %s", c.Name, c.Detail)
			}
		}
		if ok && len(checks) > 0 {
			line("✅ All checks are fine")
		}
		for _, c := range checks {
			if c.OK && (c.ID == "lists" || c.ID == "cert") {
				line("%s: %s", c.Name, c.Detail)
			}
		}
	}
	return strings.TrimSpace(b.String())
}

func thousands(n int64) string {
	s := strconv.FormatInt(n, 10)
	for i := len(s) - 3; i > 0; i -= 3 {
		s = s[:i] + "," + s[i:]
	}
	return s
}

func percent(n, of int64) string {
	if of == 0 {
		return "0%"
	}
	return fmt.Sprintf("%.1f%%", float64(n)*100/float64(of))
}

// versus: ", +12% compared to the month before"; empty if there is no whole period before.
func versus(n, old int64, whole bool, than string) string {
	if !whole || old == 0 {
		return ""
	}
	return fmt.Sprintf(", %+d%% %s", (n-old)*100/old, than)
}

// ---- anomalies ----

const (
	slotLen    = 30 * time.Minute
	minHistory = 3 * 24 * time.Hour // before there is not enough to compare
	peakTimes  = 4                  // times the average
	peakAll    = 1000               // queries in an hour, below this it is not a peak
	peakBlock  = 300
	muteHours  = 3
	muteUsual  = 300 // queries expected in those hours, below this nothing can be said
)

// anomalies compares the last hour and the last three with the average of the same
// hours of the last 7 days. Each type at most once a day; the
// silent network only once, until it comes back.
func (m *Manager) anomalies(now time.Time) string {
	end := now.Add(-2 * time.Minute).Truncate(slotLen)
	hs, err := m.St.HalfHours(end.Add(-7*24*time.Hour - muteHours*time.Hour))
	if err != nil {
		log.Printf("anomalies: %v", err)
		return ""
	}
	if len(hs) == 0 || end.Sub(time.Unix(hs[0].Start, 0)) < minHistory {
		return ""
	}
	by := map[int64]store.HalfHour{}
	for _, h := range hs {
		by[h.Start] = h
	}
	first := time.Unix(hs[0].Start, 0)
	// sum: totals of the window ending at e
	sum := func(e time.Time, d time.Duration) (all, blocked int64) {
		for t := e.Add(-d); t.Before(e); t = t.Add(slotLen) {
			h := by[t.Unix()]
			all, blocked = all+h.Queries, blocked+h.Blocked
		}
		return
	}
	// usual: the average of the same window on the previous days. With skip the
	// days without data (server off) do not count.
	usual := func(d time.Duration, skip bool) (all, blocked int64) {
		var n int64
		for i := 1; i <= 7; i++ {
			e := end.Add(-time.Duration(i) * 24 * time.Hour)
			if e.Add(-d).Before(first) {
				break
			}
			a, b := sum(e, d)
			if a == 0 && skip {
				continue
			}
			all, blocked, n = all+a, blocked+b, n+1
		}
		if n == 0 {
			return 0, 0
		}
		return all / n, blocked / n
	}
	var out []string
	once := func(id, text string) {
		last, _ := strconv.ParseInt(m.St.Setting("anomaly_"+id, "0"), 10, 64)
		if now.Unix()-last >= 24*3600 {
			m.St.SetSetting("anomaly_"+id, strconv.FormatInt(now.Unix(), 10))
			out = append(out, text)
		}
	}
	all, blocked := sum(end, time.Hour)
	uAll, uBlocked := usual(time.Hour, true)
	if uAll > 0 && all >= peakAll && all > peakTimes*uAll {
		once("queries", fmt.Sprintf("⚠️ Request peak: %s in the last hour, at this time there are usually %s. It may be a faulty or infected device.", thousands(all), thousands(uAll)))
	}
	if uAll > 0 && blocked >= peakBlock && blocked > peakTimes*uBlocked {
		once("blocks", fmt.Sprintf("⚠️ Block peak: %s in the last hour, at this time there are usually %s. It may be an app that keeps trying a blocked domain: look at the rankings in the dashboard.", thousands(blocked), thousands(uBlocked)))
	}
	// silent network: only if nodusDNS was on during all those hours
	const mute = muteHours * time.Hour
	if end.Sub(m.started) < mute {
		return strings.Join(out, "\n")
	}
	got, _ := sum(end, mute)
	want, _ := usual(mute, false)
	was := m.St.Setting("anomaly_muted", "0") == "1"
	isMute := want >= muteUsual && got*20 < want
	switch {
	case isMute && !was:
		m.St.SetSetting("anomaly_muted", "1")
		out = append(out, fmt.Sprintf("⚠️ Almost no requests in the last %d hours: %s, usually there are %s. If someone is at home, the router or the devices may be using another DNS.", muteHours, thousands(got), thousands(want)))
	case was && got > muteUsual/10 && !isMute:
		m.St.SetSetting("anomaly_muted", "0")
	}
	return strings.Join(out, "\n")
}
