package web

import (
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"

	"nodusdns/internal/store"
)

func TestAPI(t *testing.T) {
	e := newEnv(t)
	call := func(tok, method, path, body string) (int, string) {
		r := httptest.NewRequest(method, path, strings.NewReader(body))
		if tok != "" {
			r.Header.Set("Authorization", "Bearer "+tok)
		}
		rec := httptest.NewRecorder()
		e.h.ServeHTTP(rec, r)
		return rec.Code, rec.Body.String()
	}
	mk := func(form string) string {
		r := e.req("POST", "/settings/security/token", strings.NewReader(form))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		rec := httptest.NewRecorder()
		e.h.ServeHTTP(rec, r)
		tok := regexp.MustCompile(`nd_[A-Za-z0-9_-]{43}`).FindString(rec.Body.String())
		if tok == "" {
			t.Fatalf("token not shown (%d): %.300s", rec.Code, rec.Body.String())
		}
		return tok
	}
	ro, rw := mk("name=reader"), mk("name=full&full=1")
	e.app.Store.SaveDevice(store.Device{Name: "Phone", Ident: "secret-phone", Enabled: true})

	for _, c := range []struct {
		tok, method, path, body string
		code                    int
		want                    string
	}{
		{"", "GET", "status", "", 401, "unauthorized"},
		{ro, "GET", "status", "", 200, `"paused":false`},
		{ro, "GET", "status", "", 200, `"ok":false,"warn":true,"detail":"starting: to look at"`},
		{ro, "GET", "status", "", 200, `"cert_expires":null,"disk_free":`},
		{ro, "GET", "token", "", 200, `{"name":"reader","full":false}`},
		{rw, "GET", "token", "", 200, `{"name":"full","full":true}`},
		{ro, "GET", "stats", "", 200, `"all":2`},
		{ro, "GET", "nosuch", "", 404, "not_found"},
		{ro, "GET", "devices", "", 200, "Phone"},
		{ro, "GET", "lists", "", 200, "HaGeZi Pro"},
		{ro, "GET", "services", "", 200, `"services":[`},
		{ro, "POST", "pause", `{"minutes":5}`, 403, "read_only"},
		{ro, "DELETE", "blocks/x.example", "", 403, "read_only"},
		{rw, "POST", "pause", `{"minutes":7}`, 400, "invalid_minutes"},
		{rw, "POST", "pause", `{"mins":5}`, 400, "invalid_json"},
		{rw, "POST", "pause", `{"minutes":30}`, 200, `"paused":true`},
		{rw, "DELETE", "pause", "", 200, `"paused":false,"until":null`},
		{rw, "POST", "blocks", `{"domain":"not valid!"}`, 400, "invalid_domain"},
		{rw, "POST", "blocks", `{"domain":"Tracker.example"}`, 201, `"tracker.example"`},
		{ro, "GET", "blocks", "", 200, `{"domains":["tracker.example"]}`},
		{ro, "GET", "check?domain=", "", 400, "invalid_domain"},
		{rw, "DELETE", "blocks/tracker.example", "", 204, ""},
		{rw, "DELETE", "blocks/tracker.example", "", 404, "not_found"},
		{rw, "POST", "allows", `{"domain":"ok.example"}`, 201, "ok.example"},
		{rw, "PUT", "services/nobody", `{"blocked":true}`, 404, "not_found"},
	} {
		code, body := call(c.tok, c.method, "/api/v1/"+c.path, c.body)
		if code != c.code || !strings.Contains(body, c.want) {
			t.Errorf("%s %s: %d %s (want %d, %q)", c.method, c.path, code, body, c.code, c.want)
		}
		if strings.Contains(body, "secret-phone") {
			t.Errorf("%s: the device ID must not come out", c.path)
		}
	}

	if _, body := call(ro, "GET", "/api/v1/status", ""); strings.Contains(body, `"disk_free":null`) {
		t.Errorf("free space missing: %s", body)
	}

	// the panel cookie is not enough for the API, the token does not open the panel
	if code, _ := e.get("/api/v1/status"); code != 401 {
		t.Errorf("API with the cookie: %d", code)
	}
	if code, _ := call(rw, "GET", "/settings/security", ""); code == 200 {
		t.Error("the token opens the panel")
	}
	// wrong tokens: slowed down, but the right one keeps getting in
	last := 0
	for range 7 {
		last, _ = call("nd_wrong", "GET", "/api/v1/status", "")
	}
	if code, _ := call(ro, "GET", "/api/v1/status", ""); last != 429 || code != 200 {
		t.Errorf("limit: %d, right token %d", last, code)
	}
	// only the hash in the database; once revoked it no longer works
	ts, _ := e.app.Store.APITokens()
	if len(ts) != 2 || ts[0].Name != "full" || !ts[0].Full || ts[1].Full {
		t.Fatalf("token: %+v", ts)
	}
	e.app.Store.DeleteAPIToken(ts[1].ID)
	if code, _ := call(ro, "GET", "/api/v1/status", ""); code == 200 {
		t.Errorf("revoked token: %d", code)
	}
	if _, b := e.get("/settings/security"); strings.Contains(b, rw) || !strings.Contains(b, "full") {
		t.Error("wrong token list")
	}
}
