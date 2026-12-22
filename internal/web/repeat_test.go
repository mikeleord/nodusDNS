package web

import (
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

// Repeated blocks of the same address: "login blocked" line, long
// block without CrowdSec, only the line for CrowdSec if it is on, never for the
// own networks.
func TestLoginRepeat(t *testing.T) {
	e := newEnv(t)
	l := captureLog(t)
	// real path: 5 wrong passwords from the same address
	for i := 0; i < 5; i++ {
		r := httptest.NewRequest("POST", "/login", strings.NewReader(url.Values{"username": {"nobody" + string(rune('a'+i))}, "password": {"no"}}.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.Header.Set("Origin", "http://example.com")
		r.RemoteAddr = "198.51.100.30:4000"
		e.h.ServeHTTP(httptest.NewRecorder(), r)
	}
	if !strings.Contains(l.String(), "nodusdns: login blocked ip=198.51.100.30 duration=60 count=1 repeat=0 crowdsec=0\n") {
		t.Fatalf("line of the first block missing:\n%s", l.String())
	}

	block := func(ip string) {
		r := httptest.NewRequest("GET", "/", nil)
		r.RemoteAddr = ip + ":4000"
		e.app.Limiter.Hold(clientKey(r), time.Minute)
		e.app.loginBlocked(r, clientKey(r))
	}
	wait := func(ip string) time.Duration { return e.app.Limiter.Wait("ip:" + ip) }
	for range 3 {
		block("198.51.100.31")
	}
	if !strings.Contains(l.String(), "ip=198.51.100.31 duration=86400 count=3 repeat=1 crowdsec=0\n") || wait("198.51.100.31") < 23*time.Hour {
		t.Errorf("without CrowdSec the 3rd block must last 24 hours (%v):\n%s", wait("198.51.100.31"), l.String())
	}
	// never the own networks
	for range 3 {
		block("127.0.0.1")
	}
	if !strings.Contains(l.String(), "ip=127.0.0.1 duration=60 count=3 repeat=0 crowdsec=0\n") {
		t.Errorf("own network treated as repeat offender:\n%s", l.String())
	}
	// CrowdSec on: it decides, nodusDNS keeps the block short
	if err := e.app.CrowdSec.SetOn(t.Context(), true); err != nil {
		t.Fatal(err)
	}
	for range 3 {
		block("198.51.100.32")
	}
	if !strings.Contains(l.String(), "ip=198.51.100.32 duration=60 count=3 repeat=1 crowdsec=1\n") || wait("198.51.100.32") > time.Hour {
		t.Errorf("with CrowdSec on (%v):\n%s", wait("198.51.100.32"), l.String())
	}
	// threshold off
	e.app.Store.SetSetting("login_repeat", "0")
	block("198.51.100.33")
	block("198.51.100.33")
	block("198.51.100.33")
	if !strings.Contains(l.String(), "ip=198.51.100.33 duration=60 count=3 repeat=0 crowdsec=1\n") {
		t.Errorf("threshold off:\n%s", l.String())
	}
	checkLogPrivacy(t, l.String())
}

func TestRepeatsWindow(t *testing.T) {
	var r repeats
	now := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	r.add("a", now)
	r.add("a", now.Add(time.Hour))
	if n := r.add("a", now.Add(24*time.Hour+30*time.Minute)); n != 2 {
		t.Errorf("after 24 and a half hours %d blocks, want 2", n)
	}
}
