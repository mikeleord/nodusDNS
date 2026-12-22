package health

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"nodusdns/internal/notify"
)

func TestAlerts(t *testing.T) {
	var mu sync.Mutex
	var got []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var m map[string]string
		json.NewDecoder(r.Body).Decode(&m)
		mu.Lock()
		got = append(got, m["text"])
		mu.Unlock()
	}))
	defer srv.Close()
	n := notify.New(filepath.Join(t.TempDir(), "notify.json"))
	if err := n.Save(notify.Conf{Webhook: notify.Channel{On: true, URL: srv.URL}}); err != nil {
		t.Fatal(err)
	}
	m := New(nil, n)
	m.started = m.started.Add(-StartGrace) // outside the grace period
	up := true
	m.Add("dns", "DNS", func(ctx context.Context) (bool, bool, string) {
		if up {
			return true, false, "ok"
		}
		return false, false, "not answering"
	})
	ctx := context.Background()
	m.RunOnce(ctx)
	up = false
	m.RunOnce(ctx) // first failure: no alert (it could be a restart)
	if len(got) != 0 {
		t.Fatalf("alert at the first failure: %v", got)
	}
	if p := m.Problems(); len(p) != 1 || p[0].Detail != "not answering" {
		t.Errorf("problems: %+v", p)
	}
	m.RunOnce(ctx)
	m.RunOnce(ctx) // the third does not repeat the alert
	if len(got) != 1 || !strings.HasPrefix(got[0], "🔴 DNS") {
		t.Fatalf("alerts: %v", got)
	}
	up = true
	m.RunOnce(ctx)
	if len(got) != 2 || !strings.HasPrefix(got[1], "✅ DNS") {
		t.Fatalf("recovery: %v", got)
	}
	// a single failure, then fine: no message
	up = false
	m.RunOnce(ctx)
	up = true
	m.RunOnce(ctx)
	if len(got) != 2 {
		t.Errorf("false alarm: %v", got)
	}
}

func TestNotifySaveKeepsToken(t *testing.T) {
	n := notify.New(filepath.Join(t.TempDir(), "notify.json"))
	if err := n.Save(notify.Conf{Telegram: notify.Channel{On: true, Token: "123:abc", Chat: "42"}}); err != nil {
		t.Fatal(err)
	}
	if err := n.Save(notify.Conf{Telegram: notify.Channel{On: true, Chat: "43"}}); err != nil {
		t.Fatal(err)
	}
	if c := n.Conf(); c.Telegram.Token != "123:abc" || c.Telegram.Chat != "43" {
		t.Errorf("conf: %+v", c)
	}
	if n.Save(notify.Conf{Ntfy: notify.Channel{On: true, URL: "ftp://x/y"}}) == nil {
		t.Error("invalid ntfy URL accepted")
	}
}

// In the first minutes after start a failure is "starting" (yellow) and sends no
// alerts; after the grace period it counts again.
func TestStartGrace(t *testing.T) {
	var sent int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { sent++ }))
	defer srv.Close()
	n := notify.New(filepath.Join(t.TempDir(), "notify.json"))
	if err := n.Save(notify.Conf{Webhook: notify.Channel{On: true, URL: srv.URL}}); err != nil {
		t.Fatal(err)
	}
	m := New(nil, n)
	now := m.started
	m.now = func() time.Time { return now }
	m.Add("dns", "DNS", func(context.Context) (bool, bool, string) { return false, false, "not answering" })
	ctx := context.Background()
	for i := 0; i < 3; i++ {
		now = now.Add(50 * time.Second)
		m.RunOnce(ctx)
	}
	p := m.Problems()
	if sent != 0 || len(p) != 1 || !p[0].Warn || p[0].Detail != "starting: not answering" {
		t.Fatalf("during start: %d alerts, %+v", sent, p)
	}
	now = m.started.Add(StartGrace)
	m.RunOnce(ctx)
	now = now.Add(time.Minute)
	m.RunOnce(ctx)
	if p := m.Problems(); sent != 1 || p[0].Warn || p[0].Detail != "not answering" {
		t.Fatalf("after start: %d alerts, %+v", sent, p)
	}
}

// A check that is fine and has nothing to say does not show; its problem does,
// with one alert and one "back to normal".
func TestQuietCheck(t *testing.T) {
	var got []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var m map[string]string
		json.NewDecoder(r.Body).Decode(&m)
		got = append(got, m["text"])
	}))
	defer srv.Close()
	n := notify.New(filepath.Join(t.TempDir(), "notify.json"))
	if err := n.Save(notify.Conf{Webhook: notify.Channel{On: true, URL: srv.URL}}); err != nil {
		t.Fatal(err)
	}
	m := New(nil, n)
	m.started = m.started.Add(-StartGrace)
	bad := false
	m.Add("log", "Log", func(context.Context) (bool, bool, string) {
		if bad {
			return false, true, "stopped"
		}
		return true, false, ""
	})
	ctx := context.Background()
	shown := func(want int) {
		t.Helper()
		if cs, _ := m.Checks(); len(cs) != want {
			t.Errorf("shown: %+v", cs)
		}
	}
	m.RunOnce(ctx)
	shown(0)
	bad = true
	for range 5 {
		m.RunOnce(ctx)
		shown(1)
	}
	bad = false
	m.RunOnce(ctx)
	shown(0)
	if len(got) != 2 || got[0] != "🟡 Log: stopped" || !strings.HasPrefix(got[1], "✅ Log") {
		t.Errorf("alerts: %q", got)
	}
}
