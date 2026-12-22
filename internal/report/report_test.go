package report

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"nodusdns/internal/notify"
	"nodusdns/internal/store"
)

func setup(t *testing.T) (*Manager, *store.Store) {
	st, err := store.Open(filepath.Join(t.TempDir(), "x.db"), nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	m := New(st, notify.New(filepath.Join(t.TempDir(), "n.json")), nil, nil)
	m.started = time.Now().Add(-30 * 24 * time.Hour)
	return m, st
}

// fill: 7 days with n queries and b blocked every half hour, up to end.
func fill(st *store.Store, end time.Time, n, b int64) {
	var hs []store.HalfHour
	for t := end.Add(-7 * 24 * time.Hour); t.Before(end); t = t.Add(slotLen) {
		hs = append(hs, store.HalfHour{Start: t.Unix(), Queries: n, Blocked: b})
	}
	st.SaveHalfHours(hs)
}

func TestAnomalies(t *testing.T) {
	m, st := setup(t)
	end := time.Now().Truncate(slotLen)
	now := end.Add(3 * time.Minute)
	fill(st, end, 200, 20)
	if s := m.anomalies(now); s != "" {
		t.Fatalf("normal traffic: %s", s)
	}
	last := func(n, b int64, back int) {
		var hs []store.HalfHour
		for i := 1; i <= back; i++ {
			hs = append(hs, store.HalfHour{Start: end.Add(-time.Duration(i) * slotLen).Unix(), Queries: n, Blocked: b})
		}
		st.SaveHalfHours(hs)
	}
	last(2000, 500, 2)
	s := m.anomalies(now)
	if !strings.Contains(s, "Request peak: 4,000") || !strings.Contains(s, "Block peak: 1,000") {
		t.Fatalf("peaks: %q", s)
	}
	if s := m.anomalies(now.Add(time.Minute)); s != "" {
		t.Fatalf("already alerted today: %q", s)
	}
	last(0, 0, 6)
	if s := m.anomalies(now); !strings.Contains(s, "Almost no requests") {
		t.Fatalf("silent network: %q", s)
	}
	if s := m.anomalies(now); s != "" {
		t.Fatalf("silent network, only once: %q", s)
	}
	m.started = time.Now()
	st.SetSetting("anomaly_muted", "0")
	if s := m.anomalies(now); s != "" {
		t.Fatalf("just restarted, cannot tell: %q", s)
	}
}

func TestAnomaliesNeedHistory(t *testing.T) {
	m, st := setup(t)
	end := time.Now().Truncate(slotLen)
	st.SaveHalfHours([]store.HalfHour{{Start: end.Add(-25 * time.Hour).Unix(), Queries: 10}, {Start: end.Add(-slotLen).Unix(), Queries: 90000}})
	if s := m.anomalies(end.Add(3 * time.Minute)); s != "" {
		t.Fatal(s)
	}
}

func TestLastDue(t *testing.T) {
	now := time.Date(2026, 12, 14, 7, 30, 0, 0, time.UTC) // Monday, before 8
	for every, want := range map[string]string{notify.Daily: "2026-12-13 08", notify.Weekly: "2026-12-07 08", notify.Monthly: "2026-12-01 08"} {
		if at, ok := lastDue(notify.ReportConf{Every: every, Hour: 8}, now); !ok || at.Format("2006-01-02 15") != want {
			t.Errorf("%s: %v", every, at)
		}
	}
	if at, _ := lastDue(notify.ReportConf{Every: notify.Weekly, Hour: 8}, now.Add(time.Hour)); at.Day() != 14 {
		t.Error(at)
	}
	if _, ok := lastDue(notify.ReportConf{Every: notify.Never}, now); ok {
		t.Error("never")
	}
}

// The report goes out once per due time; if the channel does not answer it arrives
// at the next attempt.
func TestReportSentOnce(t *testing.T) {
	m, st := setup(t)
	var got []string
	down := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if down {
			w.WriteHeader(500)
			return
		}
		var x map[string]string
		json.NewDecoder(r.Body).Decode(&x)
		got = append(got, x["title"]+"|"+x["text"])
	}))
	defer srv.Close()
	err := m.Notify.Save(notify.Conf{Webhook: notify.Channel{On: true, URL: srv.URL},
		Routes: map[string]notify.Route{notify.Report: {Other: true}}, Report: &notify.ReportConf{Every: notify.Weekly, Hour: 8}})
	if err != nil {
		t.Fatal(err)
	}
	mon := time.Date(2026, 12, 14, 8, 1, 0, 0, time.Local)
	for i := 1; i <= 14; i++ {
		n := int64(1000)
		if i <= 7 {
			n = 1500
		}
		st.AddDaily(mon.AddDate(0, 0, -i).Format("2006-01-02"), n, n/10)
	}
	now := mon.Add(-time.Hour)
	m.Now = func() time.Time { return now }
	m.tick(t.Context()) // first start: no old reports
	now = mon
	down = true
	m.tick(t.Context())
	down = false
	m.tick(t.Context())
	if len(got) != 0 {
		t.Fatalf("should not have arrived yet: %q", got)
	}
	m.Notify.SendKind(t.Context(), notify.Down, "test")
	if len(got) != 2 {
		t.Fatalf("late report + test: %q", got)
	}
	for _, want := range []string{"nodusDNS: report|", "from 07/12 to 13/12/2026", "Requests: 10,500, +50% compared with the week before", "Blocked: 1,050 (10.0%)", "arrived late"} {
		if !strings.Contains(got[0], want) {
			t.Errorf("missing %q in %s", want, got[0])
		}
	}
}
