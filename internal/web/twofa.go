package web

// Two-step verification: turning it on from one's own account, second step
// of the login, recovery codes, requirement per role.

import (
	"encoding/base64"
	"fmt"
	"html/template"
	"log"
	"net/http"
	"strings"
	"sync"
	"time"

	"rsc.io/qr"

	"nodusdns/internal/auth"
	"nodusdns/internal/edition"
	"nodusdns/internal/i18n"
	"nodusdns/internal/realip"
	"nodusdns/internal/store"
	"nodusdns/internal/totp"
)

const (
	twoFAPath    = "/account/2fa"
	twoFALogin   = "/login/code"
	twoFACookie  = "nd_2fa"
	twoFATime    = 5 * time.Minute  // to type the code after the password
	twoFAEnroll  = 15 * time.Minute // to scan the QR
	twoFASetting = "2fa_required"
)

// twoFAState: steps halfway, in memory only.
type twoFAState struct {
	mu     sync.Mutex
	logins map[string]halfLogin // cookie hash -> password already checked
	enroll map[int64]enrolling  // user -> key not yet confirmed
}

type halfLogin struct {
	user int64
	pass string // hash of the password used: if it changes, start again
	till time.Time
}

type enrolling struct {
	secret string
	till   time.Time
}

// twoFAPolicy: "" = optional, "admin" = required for administrators, "all" = for everyone.
func (a *App) twoFAPolicy() string {
	switch v := a.Store.Setting(twoFASetting, ""); v {
	case "admin", "all":
		return v
	}
	return ""
}

func (a *App) twoFARequired(u store.User) bool {
	p := a.twoFAPolicy()
	return p == "all" || p == "admin" && u.Role == store.RoleAdmin
}

func (a *App) twoFAPolicySave(w http.ResponseWriter, r *http.Request) {
	v := r.FormValue("mode")
	if v != "" && v != "admin" && v != "all" {
		back(w, r, secPath, "Error: invalid choice")
		return
	}
	if me, _ := userFrom(r); v != "" && me.TOTP == "" {
		back(w, r, secPath, "Error: turn it on for your own account first, so you know it works.")
		return
	}
	if err := a.Store.SetSetting(twoFASetting, v); err != nil {
		back(w, r, secPath, "Error: "+err.Error())
		return
	}
	back(w, r, secPath, "Saved.")
}

// ---- login, second step ----

// askCode: right password, the code is missing. The cookie is valid only for this.
func (a *App) askCode(w http.ResponseWriter, r *http.Request, u store.User) error {
	tok, hash, err := auth.NewToken()
	if err != nil {
		return err
	}
	now := time.Now()
	a.twoFA.mu.Lock()
	if a.twoFA.logins == nil {
		a.twoFA.logins = map[string]halfLogin{}
	}
	for k, h := range a.twoFA.logins {
		if now.After(h.till) {
			delete(a.twoFA.logins, k)
		}
	}
	a.twoFA.logins[hash] = halfLogin{u.ID, u.Pass, now.Add(twoFATime)}
	a.twoFA.mu.Unlock()
	http.SetCookie(w, &http.Cookie{Name: twoFACookie, Value: tok, Path: "/login", HttpOnly: true,
		Secure: realip.Secure(r), SameSite: http.SameSiteStrictMode, MaxAge: int(twoFATime.Seconds())})
	return nil
}

func twoFAKey(u store.User) string { return fmt.Sprintf("2fa:%d", u.ID) }

func (a *App) loginCode(w http.ResponseWriter, r *http.Request) {
	next := safeNext(r.FormValue("next"))
	var h halfLogin
	var hash string
	if c, err := r.Cookie(twoFACookie); err == nil {
		hash = auth.TokenHash(c.Value)
		a.twoFA.mu.Lock()
		h = a.twoFA.logins[hash]
		a.twoFA.mu.Unlock()
	}
	u, ok := a.Store.UserByID(h.user)
	if !ok || time.Now().After(h.till) || u.Pass != h.pass || u.TOTP == "" {
		a.renderLogin(w, r, loginData{Next: next, Error: "Time expired: type the password again."})
		return
	}
	keys := []string{twoFAKey(u), clientKey(r)}
	done, wait := a.Limiter.Start(keys...)
	if wait > 0 {
		a.renderLogin(w, r, loginData{Next: next, Code: true,
			Error: fmt.Sprintf("Too many failed attempts: try again in %d minutes.", int(wait.Minutes())+1)})
		return
	}
	good := a.checkCode(u, r.FormValue("code"))
	if !good {
		a.loginFailed(r, keys, failCode)
	}
	done()
	if !good {
		time.Sleep(300 * time.Millisecond)
		a.renderLogin(w, r, loginData{Next: next, Code: true, Error: "Wrong or already used code."})
		return
	}
	a.Limiter.OK(keys...)
	a.twoFA.mu.Lock()
	delete(a.twoFA.logins, hash)
	a.twoFA.mu.Unlock()
	http.SetCookie(w, &http.Cookie{Name: twoFACookie, Path: "/login", MaxAge: -1, HttpOnly: true, SameSite: http.SameSiteStrictMode})
	if err := a.startSession(w, r, u); err != nil {
		a.renderLogin(w, r, loginData{Next: next, Error: "Error: " + err.Error()})
		return
	}
	http.Redirect(w, r, next, http.StatusSeeOther)
}

// checkCode: app code, or recovery code. In both cases it is used up.
func (a *App) checkCode(u store.User, code string) bool {
	if step, ok := totp.Check(u.TOTP, code, time.Now(), u.TOTPStep); ok {
		return a.Store.UseTOTPStep(u.ID, step)
	}
	if a.Store.UseRecovery(u, totp.HashRecovery(code)) {
		log.Printf("recovery code used by %q", u.Username)
		return true
	}
	return false
}

// confirmCode: for the actions from the account, with the same brake as the login.
func (a *App) confirmCode(u store.User, code string) (msg string) {
	done, wait := a.Limiter.Start(twoFAKey(u))
	if wait > 0 {
		return i18n.N("Error: too many wrong attempts, try again in a few minutes")
	}
	defer done()
	if !a.checkCode(u, code) {
		a.Limiter.Fail(twoFAKey(u))
		return i18n.N("Error: wrong or already used code")
	}
	a.Limiter.OK(twoFAKey(u))
	return ""
}

// ---- activation ----

type twoFAData struct {
	QR     template.URL
	Secret string
	Key    string // the same, encrypted: it survives a restart
	Error  string
	Codes  []string
}

// Text: the codes one per line, for the Copy button.
func (d twoFAData) Text() string { return strings.Join(d.Codes, "\n") }

func (a *App) twoFAPage(w http.ResponseWriter, r *http.Request, d twoFAData) {
	w.Header().Set("Cache-Control", "no-store")
	a.renderTpl(w, r, "account", "twofactor", "Two-step verification", d)
}

// enrollText: what the page carries, encrypted. The password is there because if it
// changes the activation starts again.
func enrollText(e enrolling, pass string) string {
	return fmt.Sprintf("%s %d %s", e.secret, e.till.Unix(), auth.TokenHash(pass))
}

// enrolling: the activation started by u, from the page or, without encryption, from
// memory.
func (a *App) enrolling(u store.User, key string) (enrolling, bool) {
	var e enrolling
	if v, ok := a.Store.OpenEnroll(u.ID, key); ok {
		var till int64
		var pass string
		if _, err := fmt.Sscanf(v, "%s %d %s", &e.secret, &till, &pass); err != nil || pass != auth.TokenHash(u.Pass) {
			return e, false
		}
		e.till = time.Unix(till, 0)
	} else {
		a.twoFA.mu.Lock()
		e, ok = a.twoFA.enroll[u.ID]
		a.twoFA.mu.Unlock()
		if !ok {
			return e, false
		}
	}
	return e, time.Now().Before(e.till)
}

func (a *App) twoFAQR(w http.ResponseWriter, r *http.Request, u store.User, e enrolling, msg string) {
	secret := e.secret
	key, err := a.Store.SealEnroll(u.ID, enrollText(e, u.Pass))
	if err != nil {
		back(w, r, "/account", "Error: "+err.Error())
		return
	}
	issuer := edition.Product
	if n := a.Store.Setting("server_name", ""); n != "" {
		issuer += " " + n
	}
	c, err := qr.Encode(totp.URI(issuer, u.Username, secret), qr.M)
	if err != nil {
		back(w, r, "/account", "Error: "+err.Error())
		return
	}
	a.twoFAPage(w, r, twoFAData{Secret: secret, Key: key, Error: i18n.T(reqLang(r), msg),
		QR: template.URL("data:image/png;base64," + base64.StdEncoding.EncodeToString(c.PNG()))})
}

func (a *App) twoFAStart(w http.ResponseWriter, r *http.Request) {
	me, _ := userFrom(r)
	if me.TOTP != "" {
		back(w, r, "/account", "Error: two-step verification is already on")
		return
	}
	key := "u:" + strings.ToLower(me.Username)
	done, wait := a.Limiter.Start(key)
	if wait > 0 {
		back(w, r, "/account", "Error: too many wrong attempts, try again in a few minutes")
		return
	}
	defer done()
	if !auth.Check(me.Pass, r.FormValue("old")) {
		a.Limiter.Fail(key)
		back(w, r, "/account", "Error: the current password is wrong")
		return
	}
	secret, err := totp.NewSecret()
	if err != nil {
		back(w, r, "/account", "Error: "+err.Error())
		return
	}
	a.twoFA.mu.Lock()
	if a.twoFA.enroll == nil {
		a.twoFA.enroll = map[int64]enrolling{}
	}
	e := enrolling{secret, time.Now().Add(twoFAEnroll)}
	a.twoFA.enroll[me.ID] = e
	a.twoFA.mu.Unlock()
	a.twoFAQR(w, r, me, e, "")
}

func (a *App) twoFAConfirm(w http.ResponseWriter, r *http.Request) {
	me, _ := userFrom(r)
	e, ok := a.enrolling(me, r.FormValue("key"))
	if !ok || me.TOTP != "" {
		back(w, r, "/account", "Error: time expired, start the activation again")
		return
	}
	step, ok := totp.Check(e.secret, r.FormValue("code"), time.Now(), 0)
	if !ok {
		a.twoFAQR(w, r, me, e, i18n.N("Wrong code: wait for the next one and try again."))
		return
	}
	codes, hashes, err := totp.NewRecovery()
	if err == nil {
		err = a.Store.SetTOTP(me.ID, e.secret, step, hashes) // also closes the other sessions
	}
	if err != nil {
		back(w, r, "/account", "Error: "+err.Error())
		return
	}
	a.twoFA.mu.Lock()
	delete(a.twoFA.enroll, me.ID)
	a.twoFA.mu.Unlock()
	log.Printf("two-step verification turned on by %q", me.Username)
	a.startSession(w, r, me)
	a.twoFAPage(w, r, twoFAData{Codes: codes})
}

func (a *App) twoFACodes(w http.ResponseWriter, r *http.Request) {
	me, _ := userFrom(r)
	code := r.FormValue("code")
	if msg := a.confirmCode(me, code); msg != "" {
		back(w, r, "/account", msg)
		return
	}
	codes, hashes, err := totp.NewRecovery()
	if err == nil {
		err = a.Store.SetRecovery(me.ID, hashes)
	}
	if err != nil {
		back(w, r, "/account", "Error: "+err.Error())
		return
	}
	a.twoFAPage(w, r, twoFAData{Codes: codes})
}

func (a *App) twoFAOff(w http.ResponseWriter, r *http.Request) {
	me, _ := userFrom(r)
	if a.twoFARequired(me) {
		back(w, r, "/account", "Error: two-step verification is required for your user")
		return
	}
	code := r.FormValue("code")
	if msg := a.confirmCode(me, code); msg != "" {
		back(w, r, "/account", msg)
		return
	}
	if err := a.Store.SetTOTP(me.ID, "", 0, nil); err != nil {
		back(w, r, "/account", "Error: "+err.Error())
		return
	}
	log.Printf("two-step verification turned off by %q", me.Username)
	a.startSession(w, r, me)
	back(w, r, "/account", "Two-step verification turned off.")
}
