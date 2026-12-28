package web

import (
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"nodusdns/internal/auth"
	"nodusdns/internal/store"
)

// After the login only a page of the panel opens, never another site.
func TestSafeNext(t *testing.T) {
	for n, want := range map[string]string{
		"/":                                     "/",
		"/devices/list?q=a%20b&p=2":             "/devices/list?q=a%20b&p=2",
		"/resolution/query?name=https://a.test": "/resolution/query?name=https://a.test",
		"":                                      "/",
		"settings":                              "/",
		"https://other.test/":                   "/",
		"javascript:alert(1)":                   "/",
		"//other.test":                          "/",
		"///other.test":                         "/",
		"/\\other.test":                         "/",
		"/\t/other.test":                        "/",
		"/\n/other.test":                        "/",
		"/\r\n/other.test":                      "/",
		"\t//other.test":                        "/",
		"/\t\\other.test":                       "/",
		"/%zz":                                  "/",
		"/?msg=Call+555":                        "/",
		"/devices/list?q=a&msg=Call&err=1":      "/devices/list?q=a",
	} {
		if got := safeNext(n); got != want {
			t.Errorf("safeNext(%q) = %q, want %q", n, got, want)
		}
	}
	e := newEnv(t)
	hash, _ := auth.Hash("horse-battery-9")
	if _, err := e.app.Store.AddUser(store.User{Username: "mum", Pass: hash, Role: store.RoleAdmin}); err != nil {
		t.Fatal(err)
	}
	for n, want := range map[string]string{"/\t/other.test": "/", "/devices": "/devices"} {
		rec := e.form("/login", "", url.Values{"username": {"mum"}, "password": {"horse-battery-9"}, "next": {n}})
		if got := rec.Header().Get("Location"); got != want {
			t.Errorf("login with next=%q goes to %q, want %q", n, got, want)
		}
	}
}

// The login page shows only its own messages, not the text of a link.
func TestLoginMessage(t *testing.T) {
	e := newEnv(t)
	hash, _ := auth.Hash("horse-battery-9")
	if _, err := e.app.Store.AddUser(store.User{Username: "mum", Pass: hash, Role: store.RoleAdmin}); err != nil {
		t.Fatal(err)
	}
	get := func(path string) string {
		r := httptest.NewRequest("GET", path, nil)
		r.Header.Set("Accept-Language", "it")
		w := httptest.NewRecorder()
		e.h.ServeHTTP(w, r)
		return w.Body.String()
	}
	if b := get("/login?msg=Call+the+number+555"); strings.Contains(b, "555") {
		t.Error("the text of the link is shown")
	}
	to := e.form("/logout", "", nil).Header().Get("Location")
	if b := get(to); !strings.Contains(b, `<div class="banner">Sei uscito.</div>`) {
		t.Errorf("%s: the goodbye message is missing", to)
	}
}

// The graphics files open without login, their list does not.
func TestStaticList(t *testing.T) {
	e := newEnv(t)
	for p, want := range map[string]int{"/static/": 404, "/static/app.css": 200, "/static/app.js": 200, "/static/logo-64.png": 200, "/static/favicon.ico": 200, "/static/none": 404} {
		w := httptest.NewRecorder()
		e.h.ServeHTTP(w, httptest.NewRequest("GET", p, nil))
		if w.Code != want || strings.Contains(w.Body.String(), "<pre>") {
			t.Errorf("%s: %d", p, w.Code)
		}
	}
}
