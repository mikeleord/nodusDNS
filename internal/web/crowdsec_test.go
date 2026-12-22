package web

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"nodusdns/internal/i18n"
	"nodusdns/internal/totp"
)

// CrowdSec Unblock: only with two-step verification on, a log line
// without names, the machine password never in the page.
func TestCrowdSecUnban(t *testing.T) {
	var deleted []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/decisions/stream":
			w.Write([]byte(`{"new":[{"id":1,"scope":"Ip","type":"ban","value":"203.0.113.9","duration":"3h","origin":"crowdsec","scenario":"nodusdns/login-repeat"}],"deleted":[]}`))
		case "/v1/watchers/login":
			w.Write([]byte(`{"code":200,"token":"jwt"}`))
		case "/v1/decisions":
			deleted = append(deleted, r.URL.RawQuery)
			w.Write([]byte(`{"nbDeleted":"1"}`))
		}
	}))
	defer srv.Close()
	e := newEnv(t)
	l := captureLog(t)
	cs := e.app.CrowdSec
	cs.IsActive = nil
	cs.RunDir = t.TempDir()
	cs.St.SetSetting("crowdsec", "1")
	if err := cs.Save(t.Context(), srv.URL, "key"); err != nil {
		t.Fatal(err)
	}
	if ok, msg := e.post(secPath+"/crowdsec/machine", url.Values{"machine": {"nodusdns"}, "password": {"secret-123"}}); !ok {
		t.Fatalf("credential: %s", msg)
	}
	_, page := e.get(secPath)
	if !strings.Contains(page, "nodusdns/login-repeat") || strings.Contains(page, "secret-123") {
		t.Errorf("page: ban missing or password shown")
	}

	// without two-step verification: the button is off and a link says where to turn it on
	const link = `<a class="small" style="align-self:center" href="/account#two-step">`
	if !strings.Contains(page, `<button class="ghost" disabled>`) || !strings.Contains(page, link) {
		t.Error("without 2FA: button not disabled or link to the account missing")
	}
	// without two-step verification: nothing
	if ok, _ := e.post(secPath+"/crowdsec/unblock", url.Values{"ip": {"203.0.113.9"}}); ok || len(deleted) != 0 {
		t.Errorf("unblocked without 2FA: %v", deleted)
	}
	// turn verification on and log in again with password and code
	secret, _ := e.enable()
	e.cookie = sessionCookie(e.codeStep(cookieNamed(e.password(), twoFACookie), totp.Code(secret, time.Now().Add(30*time.Second))))
	if e.cookie == "" {
		t.Fatal("sign-in with two-step verification failed")
	}
	if _, page := e.get(secPath); strings.Contains(page, `<button class="ghost" disabled>`) || strings.Contains(page, link) {
		t.Error("with 2FA: button still disabled or link still there")
	}
	if ok, msg := e.post(secPath+"/crowdsec/unblock", url.Values{"ip": {"203.0.113.9"}}); !ok || len(deleted) != 1 || !strings.Contains(msg, "1 ban tolto") {
		t.Fatalf("unblock: %s %v", msg, deleted)
	}
	for lang, want := range map[string][2]string{
		"en": {"1 ban removed", "3 bans removed"},
		"it": {"1 ban tolto", "3 ban tolti"},
		"ro": {"1 blocare eliminată", "blocări eliminate: 3"},
	} {
		const rest = " removed. The firewall lets it through within a few seconds."
		one, many := i18n.T(lang, "Unblocked in CrowdSec: 1 ban"+rest), i18n.T(lang, "Unblocked in CrowdSec: 3 bans"+rest)
		if !strings.Contains(one, want[0]) || !strings.Contains(many, want[1]) {
			t.Errorf("%s: %q, %q", lang, one, many)
		}
	}
	if !strings.Contains(l.String(), "nodusdns: crowdsec unblocked ip=203.0.113.9 from the panel\n") {
		t.Errorf("log line:\n%s", l.String())
	}
	checkLogPrivacy(t, l.String(), "admin", "secret")
	// remove the credential
	if ok, _ := e.post(secPath+"/crowdsec/machine", url.Values{"remove": {"1"}}); !ok || cs.Status().Machine != "" {
		t.Error("credential not removed")
	}
}
