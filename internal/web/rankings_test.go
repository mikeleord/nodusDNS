package web

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"nodusdns/internal/stats"
	"nodusdns/internal/store"
)

// Settings › Security › Dashboard rankings: off by default; the panel always
// says what is saved.
func TestRankings(t *testing.T) {
	e := newEnv(t)
	d := stats.NewRankDisk(e.app.Store)
	e.app.Stats.Keep(d, false)
	e.app.Devices.Clients.Keep(d)
	do := func(method, path, cookie string, form url.Values) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, path, strings.NewReader(form.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.Header.Set("Accept-Language", "en")
		r.AddCookie(&http.Cookie{Name: cookieName, Value: cookie})
		w := httptest.NewRecorder()
		e.h.ServeHTTP(w, r)
		return w
	}
	saved := func() (n int) {
		d.Flush()
		rows, _ := e.app.Store.Rankings()
		for _, x := range rows {
			if x.Kind == store.RankDomain || x.Kind == store.RankBlocked {
				n++
			}
		}
		return n
	}
	if h := do("GET", "/", e.cookie, nil).Body.String(); saved() != 0 || !strings.Contains(h, "last 30 days · in memory only") || !strings.Contains(h, "Totals are saved, without domains.") {
		t.Error("off by default")
	}
	viewer := e.addUser("mark", store.RoleViewer)
	do("POST", "/settings/rankings", viewer, url.Values{"on": {"1"}})
	if saved() != 0 {
		t.Error("a read-only user turned it on")
	}
	do("POST", "/settings/rankings", e.cookie, url.Values{"on": {"1"}})
	if saved() != 2 {
		t.Errorf("on: %d domains saved", saved())
	}
	if h := do("GET", "/", e.cookie, nil).Body.String(); strings.Contains(h, "last 30 days · in memory only") || !strings.Contains(h, "Totals and domain rankings are saved.") {
		t.Error("on, but the panel does not say so")
	}
	do("POST", "/settings/rankings", e.cookie, url.Values{"on": {"0"}})
	if saved() != 0 {
		t.Error("off: domains still on disk")
	}
}
