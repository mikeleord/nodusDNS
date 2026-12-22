package web

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"nodusdns/internal/store"
	"nodusdns/internal/totp"
)

const testPass = "horse-battery-9"

func cookieNamed(rec *httptest.ResponseRecorder, name string) *http.Cookie {
	for _, c := range rec.Result().Cookies() {
		if c.Name == name && c.MaxAge >= 0 {
			return c
		}
	}
	return nil
}

// codeStep sends the code of the second step.
func (e *env) codeStep(half *http.Cookie, code string) *httptest.ResponseRecorder {
	r := httptest.NewRequest("POST", twoFALogin, strings.NewReader(url.Values{"code": {code}, "next": {"/blocklist"}}.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.Header.Set("Origin", "http://example.com")
	if half != nil {
		r.AddCookie(half)
	}
	rec := httptest.NewRecorder()
	e.h.ServeHTTP(rec, r)
	return rec
}

func (e *env) password() *httptest.ResponseRecorder {
	return e.form("/login", "", url.Values{"username": {"admin"}, "password": {testPass}})
}

// enable turns the verification on from one's own account; returns key and recovery codes.
func (e *env) enable() (string, []string) {
	e.t.Helper()
	rec := e.form(twoFAPath+"/start", e.cookie, url.Values{"old": {testPass}})
	m := regexp.MustCompile(`<code>([A-Z2-7]{32})</code>`).FindStringSubmatch(rec.Body.String())
	if m == nil || !strings.Contains(rec.Body.String(), "data:image/png;base64,") {
		e.t.Fatalf("QR page: %d %.300s", rec.Code, rec.Body.String())
	}
	if u, _ := e.app.Store.UserByName("admin"); u.TOTP != "" {
		e.t.Fatal("active before the confirmation")
	}
	if rec := e.form(twoFAPath+"/confirm", e.cookie, url.Values{"code": {"abcdef"}}); !strings.Contains(rec.Body.String(), m[1]) {
		e.t.Fatal("with a wrong code it retries with the same key")
	}
	// the previous interval: so the current one stays usable to log in
	rec = e.form(twoFAPath+"/confirm", e.cookie, url.Values{"code": {totp.Code(m[1], time.Now().Add(-30*time.Second))}})
	codes := regexp.MustCompile(`(?m)^(?:<pre class="zonefile">)?([a-z2-9]{5}-[a-z2-9]{5})$`).FindAllStringSubmatch(strings.Split(rec.Body.String(), "</pre>")[0], -1)
	if len(codes) != totp.RecoveryCount {
		e.t.Fatalf("recovery codes: %d %s", len(codes), rec.Body.String())
	}
	old := e.cookie
	if e.cookie = sessionCookie(rec); e.cookie == "" {
		e.t.Fatal("whoever enables it must stay signed in")
	}
	if rec := e.form("/account/language", old, url.Values{"language": {"it"}}); !strings.HasPrefix(rec.Header().Get("Location"), "/login") {
		e.t.Error("the earlier sessions must be closed")
	}
	var out []string
	for _, c := range codes {
		out = append(out, c[1])
	}
	return m[1], out
}

func TestTwoFactorLogin(t *testing.T) {
	e := newEnv(t)
	if rec := e.form(twoFAPath+"/start", e.cookie, url.Values{"old": {"wrong"}}); strings.Contains(rec.Body.String(), "data:image/png") {
		t.Fatal("QR without the right password")
	}
	secret, rec8 := e.enable()

	rec := e.password()
	half := cookieNamed(rec, twoFACookie)
	if sessionCookie(rec) != "" || half == nil || !strings.Contains(rec.Body.String(), `name="code"`) {
		t.Fatalf("the password alone must not be enough: %d", rec.Code)
	}
	if sessionCookie(e.codeStep(nil, totp.Code(secret, time.Now()))) != "" {
		t.Fatal("code accepted without the password")
	}
	if rec := httptest.NewRecorder(); true { // the halfway cookie is not a session
		r := httptest.NewRequest("GET", "/", nil)
		r.AddCookie(&http.Cookie{Name: cookieName, Value: half.Value})
		if e.h.ServeHTTP(rec, r); rec.Code != http.StatusSeeOther {
			t.Fatal("half cookie accepted as a session")
		}
	}
	if sessionCookie(e.codeStep(half, "abcdef")) != "" {
		t.Fatal("wrong code accepted")
	}
	code := totp.Code(secret, time.Now())
	rec = e.codeStep(half, code)
	if sessionCookie(rec) == "" || rec.Header().Get("Location") != "/blocklist" {
		t.Fatalf("right code: %d %s", rec.Code, rec.Body.String())
	}
	if sessionCookie(e.codeStep(half, rec8[0])) != "" {
		t.Error("a half step is valid only once")
	}
	half = cookieNamed(e.password(), twoFACookie)
	if sessionCookie(e.codeStep(half, code)) != "" {
		t.Error("same code used twice")
	}
	if sessionCookie(e.codeStep(half, strings.ToUpper(rec8[0]))) == "" {
		t.Error("recovery code refused")
	}
	half = cookieNamed(e.password(), twoFACookie)
	if sessionCookie(e.codeStep(half, rec8[0])) != "" {
		t.Error("recovery code used twice")
	}
	if u, _ := e.app.Store.UserByName("admin"); u.RecoveryLeft() != totp.RecoveryCount-1 {
		t.Errorf("codes left: %d", u.RecoveryLeft())
	}
}

// Whoever has the password cannot try codes forever: redoing the first
// step does not reset the count.
func TestTwoFactorLimit(t *testing.T) {
	e := newEnv(t)
	_, codes := e.enable()
	for range 6 {
		rec := e.password()
		if h := cookieNamed(rec, twoFACookie); h != nil {
			e.codeStep(h, "000000x")
		}
	}
	u, _ := e.app.Store.UserByName("admin")
	if e.app.Limiter.Wait(twoFAKey(u)) == 0 {
		t.Fatal("no brake on wrong codes")
	}
	half := cookieNamed(e.password(), twoFACookie)
	if half != nil && sessionCookie(e.codeStep(half, codes[0])) != "" {
		t.Error("code accepted during the block")
	}
}

func TestTwoFactorPolicy(t *testing.T) {
	e := newEnv(t)
	if ok, _ := e.post("/settings/security/2fa", url.Values{"mode": {"all"}}); ok {
		t.Fatal("requirement accepted by someone who has not enabled it")
	}
	secret, codes := e.enable()
	if ok, msg := e.post("/settings/security/2fa", url.Values{"mode": {"admin"}}); !ok {
		t.Fatal(msg)
	}
	if ok, _ := e.post(twoFAPath+"/disable", url.Values{"code": {codes[0]}}); ok {
		t.Error("off even though required")
	}
	admin := e.cookie
	e.cookie = e.addUser("mark", store.RoleViewer)
	if code, _ := e.get("/"); code != 200 {
		t.Error("the requirement for administrators does not concern the others")
	}
	mark, _ := e.app.Store.UserByName("mark")
	e.cookie = admin
	if ok, msg := e.post("/settings/security/2fa", url.Values{"mode": {"all"}}); !ok {
		t.Fatal(msg)
	}
	e.cookie = e.addUser("luca", store.RoleAdmin)
	if code, _ := e.get("/settings/security"); code != http.StatusSeeOther {
		t.Errorf("without verification it goes to the account: %d", code)
	}
	if code, body := e.get("/account"); code != 200 || !strings.Contains(body, "attivala per continuare") {
		t.Errorf("account: %d", code)
	}
	e.app.Store.SetTOTP(mark.ID, secret, 0, nil)
	e.cookie = admin
	if ok, msg := e.post("/settings/users/2fa", url.Values{"id": {"2"}}); !ok {
		t.Fatal(msg)
	}
	if u, _ := e.app.Store.UserByName("mark"); u.TOTP != "" {
		t.Error("verification not removed")
	}
	if ok, _ := e.post("/settings/users/2fa", url.Values{"id": {"1"}}); ok {
		t.Error("one's own user does not go through here")
	}
	if ok, msg := e.post("/settings/security/2fa", url.Values{"mode": {""}}); !ok {
		t.Fatal(msg)
	}
	if ok, msg := e.post(twoFAPath+"/disable", url.Values{"code": {codes[1]}}); !ok {
		t.Errorf("disable: %s", msg)
	}
	if rec := e.password(); sessionCookie(rec) == "" {
		t.Error("when off the password is enough")
	}
}
