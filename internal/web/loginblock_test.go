package web

import (
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

// Login blocks show in "Blocked now" even with automatic DNS
// blocking off, and Unblock removes them without writing names in the log.
func TestLoginBlockedList(t *testing.T) {
	e := newEnv(t)
	l := captureLog(t)
	_, page := e.get(secPath)
	if strings.Contains(page, "Bloccati adesso") {
		t.Fatal("without blocks and with automatic blocking off the list must not appear")
	}
	// 5 wrong passwords for "admin" from the same address
	for range 5 {
		r := httptest.NewRequest("POST", "/login", strings.NewReader(url.Values{"username": {"admin"}, "password": {"no"}}.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.Header.Set("Origin", "http://example.com")
		r.RemoteAddr = "198.51.100.40:4000"
		e.h.ServeHTTP(httptest.NewRecorder(), r)
	}
	e.app.Limiter.Hold("ip:198.51.100.41", 24*time.Hour) // long block
	e.app.Limiter.Hold("api:ip:198.51.100.41", time.Minute)
	_, page = e.get(secPath)
	for _, want := range []string{"Bloccati adesso", "<code>198.51.100.40</code>", "nome utente <b>admin</b>",
		`value="ip:198.51.100.40"`, `value="u:admin"`, "password sbagliate", "bloccato più volte in 24 ore",
		"qui compaiono solo i blocchi del login"} {
		if !strings.Contains(page, want) {
			t.Errorf("%q missing in the page", want)
		}
	}
	if n := strings.Count(page, `value="ip:198.51.100.41"`); n != 1 {
		t.Errorf("login and API from the same address: %d rows, want 1", n)
	}
	if strings.Contains(page, "api:ip:") {
		t.Error("the api: key must not reach the page")
	}

	if ok, msg := e.post(secPath+"/login/unblock", url.Values{"key": {"ip:198.51.100.41"}}); !ok {
		t.Fatalf("unblock address: %s", msg)
	}
	if e.app.Limiter.Wait("ip:198.51.100.41", "api:ip:198.51.100.41") != 0 {
		t.Error("address still blocked")
	}
	// the 24-hour count starts again from zero
	e.app.repeats.add("198.51.100.40", time.Now())
	if ok, _ := e.post(secPath+"/login/unblock", url.Values{"key": {"ip:198.51.100.40"}}); !ok {
		t.Fatal("unblock 198.51.100.40")
	}
	if n := e.app.repeats.add("198.51.100.40", time.Now()); n != 1 {
		t.Errorf("after Unblock the count is %d, want 1", n)
	}
	if ok, _ := e.post(secPath+"/login/unblock", url.Values{"key": {"u:admin"}}); !ok || e.app.Limiter.Wait("u:admin") != 0 {
		t.Error("username still blocked")
	}
	for _, bad := range []string{"", "setup", "u:", "ip:not-an-ip", "api:ip:198.51.100.40"} {
		if ok, _ := e.post(secPath+"/login/unblock", url.Values{"key": {bad}}); ok {
			t.Errorf("key %q accepted", bad)
		}
	}
	if !strings.Contains(l.String(), "nodusdns: login unblocked ip=198.51.100.41 from the panel\n") ||
		!strings.Contains(l.String(), "nodusdns: login unblocked user from the panel\n") {
		t.Errorf("unblock lines missing:\n%s", l.String())
	}
	checkLogPrivacy(t, l.String(), "admin")
	_, page = e.get(secPath)
	if strings.Contains(page, "Bloccati adesso") {
		t.Error("after the unblocks the list must disappear")
	}
}

// A viewer cannot unblock.
func TestLoginUnblockAdminOnly(t *testing.T) {
	e := newEnv(t)
	e.app.Limiter.Hold("ip:198.51.100.42", time.Hour)
	e.cookie = e.addUser("guest", "viewer")
	r := e.req("POST", secPath+"/login/unblock", strings.NewReader(url.Values{"key": {"ip:198.51.100.42"}}.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	e.h.ServeHTTP(httptest.NewRecorder(), r)
	if e.app.Limiter.Wait("ip:198.51.100.42") == 0 {
		t.Error("a read-only user unblocked")
	}
}
