package web

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"nodusdns/internal/i18n"
)

// A row of "Blocked now" whose address is also banned by CrowdSec says so,
// with a link to the CrowdSec section. The page never asks CrowdSec.
func TestAlsoBannedNotice(t *testing.T) {
	calls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		w.Write([]byte(`{"deleted":[],"new":[
		 {"id":1,"scope":"Ip","type":"ban","value":"203.0.113.9","duration":"3h","origin":"crowdsec","scenario":"nodusdns/login-repeat"},
		 {"id":2,"scope":"Range","type":"ban","value":"192.0.2.0/24","duration":"3h","origin":"cscli","scenario":"manual"},
		 {"id":3,"scope":"Ip","type":"ban","value":"2001:db8:1::5","duration":"3h","origin":"crowdsec","scenario":"nodusdns/dns-repeat"},
		 {"id":4,"scope":"Ip","type":"ban","value":"198.51.100.8","duration":"3h","origin":"CAPI","scenario":"community"}]}`))
	}))
	defer srv.Close()
	e := newEnv(t)
	for _, ip := range []string{"203.0.113.9", "192.0.2.7", "198.51.100.7", "198.51.100.8"} {
		e.app.Limiter.Hold("ip:"+ip, time.Hour)
	}
	e.app.Limiter.Hold("u:admin", time.Hour)
	// DNS rows, as dnsdist writes them
	e.app.Filter.DnsdistRun = t.TempDir()
	until := time.Now().Add(time.Hour).Unix()
	if err := os.WriteFile(filepath.Join(e.app.Filter.DnsdistRun, "blocks.txt"),
		fmt.Appendf(nil, "192.0.2.50/32 %d 1 queries\n2001:db8:1::/64 %d 1 queries\n198.51.100.60/32 %d 1 queries\n", until, until, until), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := e.app.Filter.SetAbuseOn(true); err != nil {
		t.Fatal(err)
	}
	const link = `<a class="sub warn" href="#crowdsec">`

	// CrowdSec off: nothing changes
	if _, page := e.get(secPath); strings.Contains(page, link) || !strings.Contains(page, "<code>203.0.113.9</code>") {
		t.Error("CrowdSec off: notice shown, or row missing")
	}

	cs := e.app.CrowdSec
	cs.IsActive = nil
	cs.RunDir = t.TempDir()
	cs.St.SetSetting("crowdsec", "1")
	if err := cs.Save(t.Context(), srv.URL, "key"); err != nil {
		t.Fatal(err)
	}
	before := calls
	_, page := e.get(secPath)
	if calls != before {
		t.Errorf("the page asked CrowdSec %d times", calls-before)
	}
	text := i18n.T("it", "also banned by CrowdSec")
	for row, ban := range map[string]string{
		"203.0.113.9":     "",
		"192.0.2.7":       " (192.0.2.0/24)",
		"192.0.2.50":      " (192.0.2.0/24)",
		"2001:db8:1::/64": " (2001:db8:1::5)", // one address of the blocked network
	} {
		if !strings.Contains(page, "<code>"+row+"</code>"+link+text+ban+"</a>") {
			t.Errorf("%s: notice missing", row)
		}
	}
	// blocked only here, or banned by the community: not in the CrowdSec table
	for _, row := range []string{"198.51.100.7", "198.51.100.8", "198.51.100.60"} {
		if !strings.Contains(page, "<code>"+row+"</code></span>") {
			t.Errorf("%s: row missing or with the notice", row)
		}
	}
	if n := strings.Count(page, link); n != 4 {
		t.Errorf("%d notices, want 4", n)
	}

	if err := cs.SetOn(t.Context(), false); err != nil {
		t.Fatal(err)
	}
	if _, page := e.get(secPath); strings.Contains(page, link) {
		t.Error("CrowdSec turned off: notice still there")
	}
}
