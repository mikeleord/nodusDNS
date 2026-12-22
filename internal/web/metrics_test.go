package web

import (
	"context"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"

	"nodusdns/internal/auth"
	"nodusdns/internal/edition"
	"nodusdns/internal/health"
	"nodusdns/internal/store"
)

func TestMetrics(t *testing.T) {
	e := newEnv(t)
	hm := health.New(e.app.Store, nil)
	hm.Add("good", "Good", func(context.Context) (bool, bool, string) { return true, false, "answers from 192.0.2.7" })
	hm.Add("bad", "Bad", func(context.Context) (bool, bool, string) {
		return false, true, "no address: home.example, 2001:db8::7"
	})
	hm.RunOnce(t.Context())
	e.app.Health = hm
	e.app.Store.SaveDevice(store.Device{Name: "Phone", Ident: "192.0.2.9", Enabled: true})
	e.app.Store.AddCustom("tracker.example", "block")

	for tok, full := range map[string]bool{"nd_reader": false, "nd_full": true} {
		if err := e.app.Store.AddAPIToken(tok, auth.TokenHash(tok), full); err != nil {
			t.Fatal(err)
		}
	}
	call := func(tok string) *httptest.ResponseRecorder {
		r := httptest.NewRequest("GET", "/api/v1/metrics", nil)
		if tok != "" {
			r.Header.Set("Authorization", "Bearer "+tok)
		}
		rec := httptest.NewRecorder()
		e.h.ServeHTTP(rec, r)
		return rec
	}

	// no token, wrong token, panel cookie: nothing comes out
	for _, tok := range []string{"", "nd_wrong"} {
		if rec := call(tok); rec.Code != 401 || strings.Contains(rec.Body.String(), "nodusdns_") {
			t.Errorf("token %q: %d %s", tok, rec.Code, rec.Body)
		}
	}
	if code, body := e.get("/api/v1/metrics"); code != 401 || strings.Contains(body, "nodusdns_") {
		t.Errorf("with the cookie: %d %s", code, body)
	}

	has := func(when, body string, want ...string) {
		t.Helper()
		for _, w := range want {
			if !strings.Contains("\n"+body, "\n"+w+"\n") {
				t.Errorf("%s: missing %q in:\n%s", when, w, body)
			}
		}
	}
	if rec := call("nd_full"); rec.Code != 200 {
		t.Errorf("full token: %d", rec.Code)
	}
	rec := call("nd_reader")
	body := rec.Body.String()
	if ct := rec.Header().Get("Content-Type"); rec.Code != 200 || ct != "text/plain; version=0.0.4; charset=utf-8" {
		t.Fatalf("read-only token: %d, Content-Type %q", rec.Code, ct)
	}
	has("start", body,
		"# TYPE nodusdns_queries_total counter", "nodusdns_queries_total 2",
		"# TYPE nodusdns_blocked_queries_total counter", "nodusdns_blocked_queries_total 1",
		"# TYPE nodusdns_blocklist_domains gauge", "nodusdns_blocklist_domains 0",
		"# TYPE nodusdns_pause_active gauge", "nodusdns_pause_active 0",
		"# TYPE nodusdns_build_info gauge", `nodusdns_build_info{version="`+edition.Version+`"} 1`,
		"# TYPE nodusdns_health_check_ok gauge", `nodusdns_health_check_ok{check="good"} 1`, `nodusdns_health_check_ok{check="bad"} 0`)

	// every line is well formed, every sample comes after its HELP and TYPE
	if !strings.HasSuffix(body, "\n") {
		t.Error("the last line must end with a newline")
	}
	help := regexp.MustCompile(`^# HELP (nodusdns_[a-z_]+) \S.*$`)
	kind := regexp.MustCompile(`^# TYPE (nodusdns_[a-z_]+) (counter|gauge)$`)
	value := regexp.MustCompile(`^(nodusdns_[a-z_]+)(\{[a-z]+="[^"\\]*"\})? [0-9]+$`)
	var helped, typed string
	for _, l := range strings.Split(strings.TrimSuffix(body, "\n"), "\n") {
		if m := help.FindStringSubmatch(l); m != nil {
			helped = m[1]
		} else if m := kind.FindStringSubmatch(l); m != nil && m[1] == helped {
			typed = m[1]
		} else if m := value.FindStringSubmatch(l); m == nil || m[1] != typed {
			t.Errorf("line not valid: %q", l)
		}
	}

	// privacy: no domains, addresses or devices, not even from the check details
	for _, s := range []string{"example", "192.0.2", "2001:db8", "Phone"} {
		if strings.Contains(body, s) {
			t.Errorf("%q must not come out:\n%s", s, body)
		}
	}
	if ip := regexp.MustCompile(`\d+\.\d+\.\d+\.\d+`).FindString(strings.ReplaceAll(body, edition.Version, "")); ip != "" {
		t.Errorf("address in the output: %s", ip)
	}

	// a query reclassified as blocked: the total stays, the blocked ones grow
	e.app.Stats.Reclassify("example.com.", 1)
	if err := e.app.Filter.Pause(5); err != nil {
		t.Fatal(err)
	}
	has("after", call("nd_reader").Body.String(), "nodusdns_queries_total 2", "nodusdns_blocked_queries_total 2", "nodusdns_pause_active 1")
}

func TestMetricsEscape(t *testing.T) {
	got := metricsText([]metric{{"m", "gauge", "Text.", "l", []sample{{"a\\b\"c\nd", 1}}}})
	if want := "# HELP m Text.\n# TYPE m gauge\nm{l=\"a\\\\b\\\"c\\nd\"} 1\n"; got != want {
		t.Errorf("got %q, want %q", got, want)
	}
}
