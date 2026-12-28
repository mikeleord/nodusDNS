package web

import (
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"nodusdns/internal/store"
	"nodusdns/internal/totp"
)

// enrollPage: the key shown and the hidden field of the page with the QR.
func (e *env) enrollPage() (secret, key string) {
	e.t.Helper()
	body := e.form(twoFAPath+"/start", e.cookie, url.Values{"old": {testPass}}).Body.String()
	m := regexp.MustCompile(`<code>([A-Z2-7]{32})</code>`).FindStringSubmatch(body)
	if m == nil {
		e.t.Fatalf("QR page: %.300s", body)
	}
	if k := regexp.MustCompile(`name="key" value="([^"]+)"`).FindStringSubmatch(body); k != nil {
		key = strings.ReplaceAll(k[1], "&#43;", "+")
	}
	return m[1], key
}

func (e *env) restart() { e.app.twoFA.mu.Lock(); e.app.twoFA.enroll = nil; e.app.twoFA.mu.Unlock() }

func (e *env) isOn(name string) bool { u, _ := e.app.Store.UserByName(name); return u.TOTP != "" }

// A restart (an update, for example) between the QR and the code: the key already in
// the phone must stay good.
func TestTwoFactorAcrossRestart(t *testing.T) {
	e := newEnv(t)
	secret, key := e.enrollPage()
	e.restart()
	// a wrong code asks again, with the same key
	rec := e.form(twoFAPath+"/confirm", e.cookie, url.Values{"key": {key}, "code": {"abcdef"}})
	if !strings.Contains(rec.Body.String(), secret) || !strings.Contains(rec.Body.String(), `name="key"`) {
		t.Errorf("wrong code after a restart: %d %s", rec.Code, rec.Header().Get("Location"))
	}
	rec = e.form(twoFAPath+"/confirm", e.cookie, url.Values{"key": {key}, "code": {totp.Code(secret, time.Now())}})
	if !e.isOn("admin") {
		t.Fatalf("not turned on after a restart: %d %s", rec.Code, rec.Header().Get("Location"))
	}
}

// The hidden field is good only if this server wrote it, for that user, that password
// and for a short time: otherwise the password would not be needed.
func TestTwoFactorKeyField(t *testing.T) {
	e := newEnv(t)
	admin, _ := e.app.Store.UserByName("admin")
	try := func(what, cookie, name, secret, key string) {
		t.Helper()
		e.restart()
		e.form(twoFAPath+"/confirm", cookie, url.Values{"key": {key}, "code": {totp.Code(secret, time.Now())}})
		if e.isOn(name) {
			t.Fatalf("accepted: %s", what)
		}
	}
	own, _ := totp.NewSecret()
	till := time.Now().Add(time.Minute)
	try("plain text", e.cookie, "admin", own, enrollText(enrolling{own, till}, admin.Pass))
	try("empty", e.cookie, "admin", own, "")
	secret, key := e.enrollPage()
	try("changed", e.cookie, "admin", secret, key[:len(key)-6]+"AAAAAA")
	try("of another user", e.addUser("mark", store.RoleViewer), "mark", secret, key)
	old, err := e.app.Store.SealEnroll(admin.ID, enrollText(enrolling{own, time.Now().Add(-time.Second)}, admin.Pass))
	if err != nil {
		t.Fatal(err)
	}
	try("expired", e.cookie, "admin", own, old)
	other, _ := e.app.Store.SealEnroll(admin.ID, enrollText(enrolling{own, till}, "another password"))
	try("password changed meanwhile", e.cookie, "admin", own, other)
}
