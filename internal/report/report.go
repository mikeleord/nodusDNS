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
	"nodusdns/internal/i18n"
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
		if out := m.anomalies(now); len(out) > 0 {
			log.Printf("anomalies: %s", join(out, i18n.Base, " · "))
			m.Notify.Log(ctx, notify.Anomaly, join(out, m.Notify.Lang(), "\n"))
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

func join(out []i18n.Msg, lang, sep string) string {
	var s []string
	for _, x := range out {
		s = append(s, x.In(lang))
	}
	return strings.Join(s, sep)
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

// Text: the report of the last complete days, compared with the ones before,
// in the language of the alerts.
func (m *Manager) Text(every string) string {
	lang := m.Notify.Lang()
	now := m.Now()
	day := func(back int) time.Time {
		return time.Date(now.Year(), now.Month(), now.Day()-back, 0, 0, 0, 0, now.Location())
	}
	from, prev, to := day(7), day(14), day(0)
	name, versus := i18n.N("Weekly report"), i18n.N(", %s compared with the week before")
	switch every {
	case notify.Daily:
		from, prev = day(1), day(2)
		name, versus = i18n.N("Daily report"), i18n.N(", %s compared with the day before")
	case notify.Monthly:
		to = time.Date(now.Year(), now.Month(), 1, 0, 0, 0, 0, now.Location())
		from, prev = to.AddDate(0, -1, 0), to.AddDate(0, -2, 0)
		name, versus = i18n.N("Monthly report"), i18n.N(", %s compared with the month before")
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
	raw := func(s string) { b.WriteString(s + "\n") }
	line := func(key string, a ...any) { raw(i18n.M(key, a...).In(lang)) }
	// ", +12% compared with the month before"; empty if there is no whole period before
	change := func(n, before int64) any {
		if old.days < cur.days || before == 0 {
			return ""
		}
		return i18n.M(versus, fmt.Sprintf("%+d%%", (n-before)*100/before))
	}
	last := to.AddDate(0, 0, -1)
	if from.Equal(last) {
		raw("📊 " + i18n.T(lang, name) + ": " + from.Format("02/01/2006"))
	} else {
		raw("📊 " + i18n.T(lang, name) + ": " + i18n.M("from %s to %s", from.Format("02/01"), last.Format("02/01/2006")).In(lang))
	}
	if cur.days == 0 {
		line("No requests recorded in this period.")
	} else {
		line("Requests: %s%s", i18n.Num(cur.all), change(cur.all, old.all))
		line("Blocked: %s (%s)%s", i18n.Num(cur.blocked), i18n.Percent(lang, cur.blocked, cur.all), change(cur.blocked, old.blocked))
		if every != notify.Daily {
			d, _ := time.Parse("2006-01-02", top.Day)
			line("Busiest day: %s (%s)", d.Format("02/01"), i18n.Num(top.Queries))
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
				line("🟡 To fix: %s, %s", i18n.M(c.Name), i18n.M(c.Detail))
			}
		}
		if ok && len(checks) > 0 {
			line("✅ All checks are fine")
		}
		for _, c := range checks {
			if c.OK && (c.ID == "lists" || c.ID == "cert") {
				raw(i18n.T(lang, c.Name) + ": " + i18n.T(lang, c.Detail))
			}
		}
	}
	return strings.TrimSpace(b.String())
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
func (m *Manager) anomalies(now time.Time) []i18n.Msg {
	end := now.Add(-2 * time.Minute).Truncate(slotLen)
	hs, err := m.St.HalfHours(end.Add(-7*24*time.Hour - muteHours*time.Hour))
	if err != nil {
		log.Printf("anomalies: %v", err)
		return nil
	}
	if len(hs) == 0 || end.Sub(time.Unix(hs[0].Start, 0)) < minHistory {
		return nil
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
	var out []i18n.Msg
	once := func(id string, text i18n.Msg) {
		last, _ := strconv.ParseInt(m.St.Setting("anomaly_"+id, "0"), 10, 64)
		if now.Unix()-last >= 24*3600 {
			m.St.SetSetting("anomaly_"+id, strconv.FormatInt(now.Unix(), 10))
			out = append(out, text)
		}
	}
	all, blocked := sum(end, time.Hour)
	uAll, uBlocked := usual(time.Hour, true)
	if uAll > 0 && all >= peakAll && all > peakTimes*uAll {
		once("queries", i18n.M("⚠️ Request peak: %s in the last hour, at this time there are usually %s. It may be a faulty or infected device.", i18n.Num(all), i18n.Num(uAll)))
	}
	if uAll > 0 && blocked >= peakBlock && blocked > peakTimes*uBlocked {
		once("blocks", i18n.M("⚠️ Block peak: %s in the last hour, at this time there are usually %s. It may be an app that keeps trying a blocked domain: look at the rankings in the dashboard.", i18n.Num(blocked), i18n.Num(uBlocked)))
	}
	// silent network: only if nodusDNS was on during all those hours
	const mute = muteHours * time.Hour
	if end.Sub(m.started) < mute {
		return out
	}
	got, _ := sum(end, mute)
	want, _ := usual(mute, false)
	was := m.St.Setting("anomaly_muted", "0") == "1"
	isMute := want >= muteUsual && got*20 < want
	switch {
	case isMute && !was:
		m.St.SetSetting("anomaly_muted", "1")
		out = append(out, i18n.M("⚠️ Almost no requests in the last %d hours: %s, usually there are %s. If someone is at home, the router or the devices may be using another DNS.", muteHours, i18n.Num(got), i18n.Num(want)))
	case was && got > muteUsual/10 && !isMute:
		m.St.SetSetting("anomaly_muted", "0")
	}
	return out
}
