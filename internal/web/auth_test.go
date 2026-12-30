package web

import (
	"database/sql"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"nodusdns/internal/auth"
	"nodusdns/internal/store"
)

// form sends a classic form (without fetch) and returns the response.
func (e *env) form(path, cookie string, v url.Values) *httptest.ResponseRecorder {
	r := httptest.NewRequest("POST", path, strings.NewReader(v.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.Header.Set("Origin", "http://example.com")
	if cookie != "" {
		r.AddCookie(&http.Cookie{Name: cookieName, Value: cookie})
	}
	rec := httptest.NewRecorder()
	e.h.ServeHTTP(rec, r)
	return rec
}

func sessionCookie(rec *httptest.ResponseRecorder) string {
	for _, c := range rec.Result().Cookies() {
		if c.Name == cookieName && c.MaxAge >= 0 {
			return c.Value
		}
	}
	return ""
}

func TestSetupNeedsCode(t *testing.T) {
	e := newBare(t) // database without users
	e.app.SetupCode = "ABCD-EFGH"
	rec := httptest.NewRecorder()
	e.h.ServeHTTP(rec, httptest.NewRequest("GET", "/", nil))
	if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "/setup" {
		t.Fatalf("without users it goes to the first setup: %d %s", rec.Code, rec.Header().Get("Location"))
	}
	v := url.Values{"username": {"alice"}, "password": {"horse-battery-9"}, "password2": {"horse-battery-9"}, "code": {"WRONG"}}
	if rec := e.form("/setup", "", v); e.app.Store.UserCount() != 0 || !strings.Contains(rec.Body.String(), "Codice sbagliato") {
		t.Fatal("created without the right code")
	}
	v.Set("code", "abcd-efgh")
	v.Set("password2", "different-long-phrase")
	if e.form("/setup", "", v); e.app.Store.UserCount() != 0 {
		t.Fatal("different passwords accepted")
	}
	v.Set("password2", "horse-battery-9")
	rec = e.form("/setup", "", v)
	if e.app.Store.UserCount() != 1 || sessionCookie(rec) == "" {
		t.Fatalf("first setup: %d %s", rec.Code, rec.Body.String())
	}
	if e.app.SetupCode != "" {
		t.Error("the code must be used only once")
	}
	if rec := e.form("/setup", "", v); e.app.Store.UserCount() != 1 || rec.Header().Get("Location") != "/login" {
		t.Error("second first setup accepted")
	}
}

func newBare(t *testing.T) *env {
	e := newEnv(t)
	// removes the administrator created by newEnv, getting around the last-admin check
	e.app.Store.AddUser(store.User{Username: "tmp", Pass: "x", Role: store.RoleAdmin})
	u, _ := e.app.Store.UserByName("admin")
	e.app.Store.DeleteUser(u.ID)
	u, _ = e.app.Store.UserByName("tmp")
	e.app.Store.UpdateUser(u.ID, store.RoleViewer)
	e.app.Store.DeleteUser(u.ID)
	e.cookie = ""
	return e
}

func TestLoginLogoutAndLimits(t *testing.T) {
	e := newEnv(t)
	// without session: login page, API and fetch with 401
	rec := httptest.NewRecorder()
	e.h.ServeHTTP(rec, httptest.NewRequest("GET", "/blocklist", nil))
	if rec.Code != http.StatusSeeOther || !strings.HasPrefix(rec.Header().Get("Location"), "/login?next=%2Fblocklist") {
		t.Fatalf("without session: %d %s", rec.Code, rec.Header().Get("Location"))
	}
	rec = httptest.NewRecorder()
	e.h.ServeHTTP(rec, httptest.NewRequest("GET", "/api/stats", nil))
	if rec.Code != http.StatusUnauthorized {
		t.Errorf("api without session: %d", rec.Code)
	}
	if rec.Header().Get("X-Frame-Options") != "DENY" || rec.Header().Get("Content-Security-Policy") == "" {
		t.Error("security headers missing")
	}
	// wrong password, then right
	rec = e.form("/login", "", url.Values{"username": {"admin"}, "password": {"wrong"}})
	if sessionCookie(rec) != "" || !strings.Contains(rec.Body.String(), "sbagliati") {
		t.Fatal("sign-in with a wrong password")
	}
	rec = e.form("/login", "", url.Values{"username": {"ADMIN"}, "password": {"horse-battery-9"}, "next": {"//evil.com/x"}})
	tok := sessionCookie(rec)
	if tok == "" || rec.Header().Get("Location") != "/" {
		t.Fatalf("sign-in: %d %s", rec.Code, rec.Header().Get("Location"))
	}
	c := rec.Result().Cookies()[0]
	if !c.HttpOnly || c.SameSite != http.SameSiteStrictMode {
		t.Errorf("cookie: %+v", c)
	}
	// the database holds only the token hash
	if _, ok := e.app.Store.Session(tok, sessionIdle, sessionMax); ok {
		t.Error("the plain-text token must not work as a key")
	}
	if _, ok := e.app.Store.Session(auth.TokenHash(tok), sessionIdle, sessionMax); !ok {
		t.Error("session not saved")
	}
	e.form("/logout", tok, nil)
	if _, ok := e.app.Store.Session(auth.TokenHash(tok), sessionIdle, sessionMax); ok {
		t.Error("session still valid after signing out")
	}
	// 5 errors: even the right password waits
	for i := 0; i < 5; i++ {
		e.form("/login", "", url.Values{"username": {"admin"}, "password": {"no"}})
	}
	rec = e.form("/login", "", url.Values{"username": {"admin"}, "password": {"horse-battery-9"}})
	if sessionCookie(rec) != "" || !strings.Contains(rec.Body.String(), "Troppi tentativi") {
		t.Error("no brake after 5 failures")
	}
}

func TestRolesAndCSRF(t *testing.T) {
	e := newEnv(t)
	viewer := e.addUser("granny", store.RoleViewer)
	if code, _ := (&env{t: t, h: e.h, cookie: viewer}).get("/"); code != 200 {
		t.Errorf("read-only: dashboard %d", code)
	}
	ve := &env{t: t, h: e.h, app: e.app, cookie: viewer}
	for _, p := range []string{"/resolution", "/resolution/query-log", firefoxPath, "/settings/backup", "/settings/users", "/settings/certificates"} {
		if code, _ := ve.get(p); code != http.StatusForbidden {
			t.Errorf("read-only on %s: %d", p, code)
		}
	}
	if ok, _ := ve.post("/custom/add", url.Values{"kind": {"block"}, "domains": {"x.it"}}); ok {
		t.Error("read-only changed the exceptions")
	}
	// can change their own password
	if ok, msg := ve.post("/account", url.Values{"old": {"horse-battery-9"}, "password": {"correct-staple-7"}, "password2": {"correct-staple-7"}}); !ok {
		t.Errorf("password change: %s", msg)
	}
	// POST from another site
	r := httptest.NewRequest("POST", "/custom/add", strings.NewReader("kind=block&domains=x.it"))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.Header.Set("Origin", "https://evil.example")
	r.AddCookie(&http.Cookie{Name: cookieName, Value: e.cookie})
	rec := httptest.NewRecorder()
	e.h.ServeHTTP(rec, r)
	if rec.Code != http.StatusForbidden {
		t.Errorf("CSRF: %d", rec.Code)
	}
	if bl, _ := e.app.Store.Custom("block"); len(bl) != 0 {
		t.Error("CSRF changed the exceptions")
	}
}

func TestUsersAdmin(t *testing.T) {
	e := newEnv(t)
	if ok, _ := e.post("/settings/users/add", url.Values{"username": {"granny"}, "password": {"short"}, "role": {"viewer"}}); ok {
		t.Error("short password accepted")
	}
	if ok, msg := e.post("/settings/users/add", url.Values{"username": {"granny"}, "password": {"horse-battery-9"}, "role": {"viewer"}}); !ok {
		t.Fatalf("new user: %s", msg)
	}
	if ok, _ := e.post("/settings/users/add", url.Values{"username": {"GRANNY"}, "password": {"horse-battery-9"}, "role": {"viewer"}}); ok {
		t.Error("duplicate name (capitals) accepted")
	}
	admin, _ := e.app.Store.UserByName("admin")
	if ok, _ := e.post("/settings/users/delete", url.Values{"id": {itoa(admin.ID)}}); ok {
		t.Error("the administrator removed themselves")
	}
	if ok, _ := e.post("/settings/users/update", url.Values{"id": {itoa(admin.ID)}, "role": {"viewer"}}); ok {
		t.Error("the last administrator became read-only")
	}
	n, _ := e.app.Store.UserByName("granny")
	if ok, msg := e.post("/settings/users/delete", url.Values{"id": {itoa(n.ID)}}); !ok {
		t.Errorf("remove user: %s", msg)
	}
	_, body := e.get("/settings/users")
	if strings.Contains(body, "argon2id") {
		t.Error("the password hash appears in the page")
	}
}

func itoa(n int64) string { return strconv.FormatInt(n, 10) }

// If the database refuses the new role, the panel says so and changes nothing.
func TestRoleChangeErrorIsShown(t *testing.T) {
	e := newEnv(t)
	id, err := e.app.Store.AddUser(store.User{Username: "granny", Pass: "old-hash", Role: store.RoleViewer})
	if err != nil {
		t.Fatal(err)
	}
	db, err := sql.Open("sqlite", filepath.Join(filepath.Dir(e.app.RecursorConf), "nodusdns.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.Exec(`CREATE TRIGGER no_role BEFORE UPDATE OF role ON users BEGIN SELECT RAISE(ABORT, 'disk broken'); END`); err != nil {
		t.Fatal(err)
	}
	change := url.Values{"id": {itoa(id)}, "role": {store.RoleAdmin}, "password": {"horse-battery-9"}}
	if ok, msg := e.post("/settings/users/update", change); ok || !strings.Contains(msg, "disk broken") {
		t.Errorf("failed role change: ok=%v %q", ok, msg)
	}
	if u, _ := e.app.Store.UserByID(id); u.Role != store.RoleViewer || u.Pass != "old-hash" {
		t.Errorf("the user changed anyway: role %s", u.Role)
	}
	if _, err := db.Exec(`DROP TRIGGER no_role`); err != nil {
		t.Fatal(err)
	}
	if ok, msg := e.post("/settings/users/update", change); !ok {
		t.Errorf("role change: %s", msg)
	}
	if u, _ := e.app.Store.UserByID(id); u.Role != store.RoleAdmin {
		t.Errorf("role not saved: %s", u.Role)
	}
}

// A browser that hides where the request comes from is accepted only if another
// header says that it is our page.
func TestSameOrigin(t *testing.T) {
	for _, c := range []struct {
		origin, referer, site string
		want                  bool
	}{
		{"http://example.com", "", "", true},
		{"https://evil.example", "", "", false},
		{"null", "", "", false},
		{"null", "", "cross-site", false},
		{"null", "", "same-site", false},
		{"null", "", "same-origin", true},
		{"null", "http://example.com/account", "", true},
		{"null", "https://evil.example/", "", false},
		{"", "http://example.com/account", "", true},
		{"", "https://evil.example/", "", false},
		{"", "", "", true}, // not a browser
		{"", "", "cross-site", false},
	} {
		r := httptest.NewRequest("POST", "/account", nil)
		for k, v := range map[string]string{"Origin": c.origin, "Referer": c.referer, "Sec-Fetch-Site": c.site} {
			if v != "" {
				r.Header.Set(k, v)
			}
		}
		if got := sameOrigin(r); got != c.want {
			t.Errorf("%+v: %v", c, got)
		}
	}
}

// The browser keeps no copy of the pages; the static files are not private.
func TestNoStore(t *testing.T) {
	e := newEnv(t)
	for p, want := range map[string]string{"/": "no-store", "/account": "no-store", "/settings/backup": "no-store", "/login": "no-store",
		"/api/stats": "no-store", "/nothing-here": "no-store", "/static/app.css": ""} {
		rec := httptest.NewRecorder()
		e.h.ServeHTTP(rec, e.req("GET", p, nil))
		if got := rec.Header().Get("Cache-Control"); got != want {
			t.Errorf("%s: %q", p, got)
		}
	}
}
