package web

import (
	"net/url"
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
