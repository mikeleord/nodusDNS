package web

// Access: first setup, login, sessions, roles, users.

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"

	"nodusdns/internal/auth"
	"nodusdns/internal/edition"
	"nodusdns/internal/i18n"
	"nodusdns/internal/plugins"
	"nodusdns/internal/realip"
	"nodusdns/internal/store"
)

const (
	cookieName  = "nd_sess"
	sessionIdle = 12 * time.Hour
	sessionMax  = 7 * 24 * time.Hour
)

type ctxKey struct{}

func userFrom(r *http.Request) (store.User, bool) {
	u, ok := r.Context().Value(ctxKey{}).(store.User)
	return u, ok
}

// pages reachable without login
func public(path string) bool {
	return path == "/login" || path == "/login/language" || path == twoFALogin || path == "/setup" || path == "/logout" || strings.HasPrefix(path, "/static/")
}

// system pages: administrators only
func systemOnly(path string) bool {
	for _, p := range []string{"/resolution", "/devices", "/settings/security", "/settings/protocols", "/settings/listen", "/settings/certificates", "/settings/backup",
		"/settings/alerts", "/settings/users", "/settings/plugins"} {
		if path == p || strings.HasPrefix(path, p+"/") {
			return true
		}
	}
	return false
}

// pages that read-only users can use with POST too
func selfService(path string) bool {
	return path == "/logout" || path == "/account" || path == "/account/language" || strings.HasPrefix(path, twoFAPath+"/")
}

// securityHeaders: the pages have style="..." attributes but no <style>, so only
// the attributes are allowed (browsers without style-src-elem use style-src).
func securityHeaders(w http.ResponseWriter) {
	h := w.Header()
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("X-Frame-Options", "DENY")
	h.Set("Referrer-Policy", "same-origin")
	h.Set("Content-Security-Policy", "default-src 'self'; style-src 'self' 'unsafe-inline'; style-src-elem 'self'; img-src 'self' data:; frame-ancestors 'none'; form-action 'self'; base-uri 'none'")
}

// sameOrigin: a POST must come from our pages (CSRF defence
// together with the SameSite=Strict cookie).
func sameOrigin(r *http.Request) bool {
	src := r.Header.Get("Origin")
	hidden := src == "null" // a browser that hides where the request comes from
	if src == "" || hidden {
		src = r.Header.Get("Referer")
	}
	if src == "" {
		if hidden { // in plain HTTP Sec-Fetch-Site is missing: it proves nothing
			return r.Header.Get("Sec-Fetch-Site") == "same-origin"
		}
		return r.Header.Get("Sec-Fetch-Site") == "" || r.Header.Get("Sec-Fetch-Site") == "same-origin"
	}
	u, err := url.Parse(src)
	return err == nil && strings.EqualFold(u.Host, r.Host)
}

func deny(w http.ResponseWriter, r *http.Request, code int, msg string) {
	msg = i18n.T(reqLang(r), msg)
	if r.Header.Get("X-Fetch") == "1" {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(code)
		json.NewEncoder(w).Encode(map[string]any{"ok": false, "msg": msg, "login": code == http.StatusUnauthorized})
		return
	}
	http.Error(w, msg, code)
}

// The forms open to everyone (login, code, language, first setup) are a few
// short fields: a bigger or slower body is refused before it is read, so nobody
// can fill memory or disk without an account.
const (
	maxPublicForm  = 64 << 10
	publicFormTime = 15 * time.Second
)

// publicForm reads the form of a public page within those limits; false if the
// request was refused.
func publicForm(w http.ResponseWriter, r *http.Request) bool {
	if r.Method != "POST" {
		return true
	}
	rc := http.NewResponseController(w)
	rc.SetReadDeadline(time.Now().Add(publicFormTime)) // not supported in the tests: no limit
	r.Body = http.MaxBytesReader(w, r.Body, maxPublicForm)
	err := r.ParseForm() // on its own: ParseMultipartForm hides its error
	if err == nil {
		err = r.ParseMultipartForm(maxPublicForm)
	}
	if err != nil && err != http.ErrNotMultipart {
		deny(w, r, http.StatusRequestEntityTooLarge, "Request refused: form too big or incomplete")
		return false
	}
	rc.SetReadDeadline(time.Time{})
	return true
}

// maxForm: the limit of the forms of who is signed in, the same that Go already
// has for the ones that are not multipart.
const maxForm = 10 << 20

// ownLimit: the uploads of files, each with its own limit in its handler.
func ownLimit(path string) bool {
	switch path {
	case backupPath + "/restore", backupPath + "/filters", pluginsPath + "/upload", "/resolution/zone-import", certsPath + "/upload":
		return true
	}
	return false
}

// privateForm reads the form of a page for signed in users within maxForm; false
// if the request was refused.
func privateForm(w http.ResponseWriter, r *http.Request) bool {
	if r.Method != "POST" || ownLimit(r.URL.Path) {
		return true
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxForm)
	err := r.ParseForm()
	if err == nil {
		err = r.ParseMultipartForm(maxForm)
	}
	if err != nil && err != http.ErrNotMultipart {
		deny(w, r, http.StatusRequestEntityTooLarge, "Request refused: form too big or incomplete")
		return false
	}
	return true
}

func (a *App) authMiddleware(next http.Handler) http.Handler {
	api := a.apiHandler()
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		securityHeaders(w)
		if !strings.HasPrefix(r.URL.Path, "/static/") { // private data: not kept on the disk of the browser
			w.Header().Set("Cache-Control", "no-store")
		}
		r = withLang(r, a.langFor(r, store.User{}))
		if strings.HasPrefix(r.URL.Path, apiPrefix) { // token instead of cookies
			a.apiServe(w, r, api)
			return
		}
		if r.Method == "POST" && !sameOrigin(r) {
			deny(w, r, http.StatusForbidden, "Request refused: it does not come from this page")
			return
		}
		if a.Store.UserCount() == 0 {
			if r.URL.Path != "/setup" && !strings.HasPrefix(r.URL.Path, "/static/") {
				http.Redirect(w, r, "/setup", http.StatusSeeOther)
				return
			}
			if publicForm(w, r) {
				next.ServeHTTP(w, r)
			}
			return
		}
		if public(r.URL.Path) {
			if publicForm(w, r) {
				next.ServeHTTP(w, r)
			}
			return
		}
		var u store.User
		ok := false
		if c, err := r.Cookie(cookieName); err == nil && c.Value != "" {
			u, ok = a.Store.Session(auth.TokenHash(c.Value), sessionIdle, sessionMax)
		}
		if !ok {
			if r.Header.Get("X-Fetch") == "1" || strings.HasPrefix(r.URL.Path, "/api/") {
				deny(w, r, http.StatusUnauthorized, "Session expired: sign in again")
				return
			}
			next := "/login"
			if r.Method == "GET" && r.URL.Path != "/" {
				next += "?next=" + url.QueryEscape(r.URL.RequestURI())
			}
			http.Redirect(w, r, next, http.StatusSeeOther)
			return
		}
		if u.TOTP == "" && a.twoFARequired(u) && !selfService(r.URL.Path) {
			if r.Method == "GET" && r.Header.Get("X-Fetch") != "1" {
				http.Redirect(w, r, "/account?enable2fa=1", http.StatusSeeOther)
				return
			}
			deny(w, r, http.StatusForbidden, "First turn on two-step verification, in Your account")
			return
		}
		if u.Role != store.RoleAdmin && systemOnly(r.URL.Path) {
			deny(w, r, http.StatusForbidden, "An administrator is required")
			return
		}
		// filters and settings apply to the whole network: only the administrator
		// changes them, the other roles look
		if u.Role != store.RoleAdmin && r.Method != "GET" && !selfService(r.URL.Path) {
			deny(w, r, http.StatusForbidden, "Your user can only look")
			return
		}
		r = withLang(r, a.langFor(r, u))
		if !privateForm(w, r) {
			return
		}
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), ctxKey{}, u)))
	})
}

// clientIP: the real address of the requester, for the logs. RemoteAddr is already
// the real one: realip replaces it only for trusted proxies (X-Forwarded-For
// from Settings › Protocols, PROXY protocol); from anyone else the
// headers are ignored.
func clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	a, err := netip.ParseAddr(host)
	if err != nil {
		return "-"
	}
	return a.Unmap().WithZone("").String()
}

// Reasons for a failed login, in the log line.
const (
	failUnknown = "unknown-user"
	failPass    = "password"
	failCode    = "2fa-code"
	failToken   = "api-token"
	failSetup   = "setup-code"
)

// logFail writes a stable line, easy to read for fail2ban or
// CrowdSec: nodusdns: login failed ip=<IP> reason=<reason>. For privacy
// only address and reason: never the user name typed, nor the password.
func logFail(r *http.Request, why string) {
	log.Printf("nodusdns: login failed ip=%s reason=%s", clientIP(r), why)
}

func clientKey(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	return "ip:" + host
}

func (a *App) startSession(w http.ResponseWriter, r *http.Request, u store.User) error {
	tok, hash, err := auth.NewToken()
	if err != nil {
		return err
	}
	if err := a.Store.AddSession(hash, u.ID); err != nil {
		return err
	}
	a.Store.TouchLogin(u.ID)
	http.SetCookie(w, &http.Cookie{Name: cookieName, Value: tok, Path: "/", HttpOnly: true,
		Secure: realip.Secure(r), SameSite: http.SameSiteStrictMode, MaxAge: int(sessionMax.Seconds())})
	return nil
}

type loginData struct {
	Next, Error, User, Info string
	HTTPS                   string // HTTPS address to suggest if the page is in plain text
	Setup                   bool
	Code                    bool // second step: the code is asked
	Test                    bool
	Product, Edition, EdID  string
	Lang                    string
	Langs                   []i18n.Lang
	Banners                 []plugins.Banner // plugin messages
}

func (a *App) renderLogin(w http.ResponseWriter, r *http.Request, d loginData) {
	d.Test = a.TestInstance
	d.Banners = a.Plugins.Banners()
	d.Product, d.Edition, d.EdID = edition.Product, edition.Name(), edition.ID()
	if !realip.Secure(r) && a.HTTPSAddr != nil {
		if addr := a.HTTPSAddr(r); addr != "" {
			d.HTTPS = addr
		}
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	d.Lang, d.Langs = reqLang(r), i18n.Langs()
	d.Error, d.Info = i18n.T(d.Lang, d.Error), i18n.T(d.Lang, d.Info)
	if err := a.page(r, "login").ExecuteTemplate(w, "login", d); err != nil {
		log.Printf("web: login: %v", err)
	}
}

// safeNext: the page to open after the login, only one of ours. Browsers drop
// tabs and new lines from an address and read \ as /, so "/<tab>/other.site"
// would lead away: with those characters it goes to the first page.
func safeNext(n string) string {
	if strings.ContainsFunc(n, func(c rune) bool { return c < ' ' || c == 0x7f || c == '\\' }) {
		return "/"
	}
	u, err := url.Parse(n)
	if err != nil || u.Scheme != "" || u.Hostname() != "" || !strings.HasPrefix(n, "/") || strings.HasPrefix(n, "//") {
		return "/"
	}
	// a message in the address would be shown after the login as if it were ours
	q := u.Query()
	if q.Has("msg") || q.Has("err") {
		q.Del("msg")
		q.Del("err")
		u.RawQuery = q.Encode()
		return u.String()
	}
	return n
}

// loginMsgs: the messages the login page can show. The address carries only
// the key: its text would be shown to anyone, whoever wrote the link.
var loginMsgs = map[string]string{"logout": i18n.N("You are logged out.")}

func (a *App) loginPage(w http.ResponseWriter, r *http.Request) {
	if c, err := r.Cookie(cookieName); err == nil {
		if _, ok := a.Store.Session(auth.TokenHash(c.Value), sessionIdle, sessionMax); ok {
			http.Redirect(w, r, "/", http.StatusSeeOther)
			return
		}
	}
	a.renderLogin(w, r, loginData{Next: safeNext(r.URL.Query().Get("next")), Info: loginMsgs[r.URL.Query().Get("msg")]})
}

func (a *App) loginPost(w http.ResponseWriter, r *http.Request) {
	name := strings.TrimSpace(r.FormValue("username"))
	pw := r.FormValue("password")
	next := safeNext(r.FormValue("next"))
	keys := []string{"u:" + strings.ToLower(name), clientKey(r)}
	done, wait := a.Limiter.Start(keys...)
	if wait > 0 {
		a.renderLogin(w, r, loginData{Next: next, User: name,
			Error: fmt.Sprintf("Too many failed attempts: try again in %d minutes.", int(wait.Minutes())+1)})
		return
	}
	u, ok := a.Store.UserByName(name)
	good := false
	if ok {
		good = auth.Check(u.Pass, pw)
	} else {
		auth.CheckDummy(pw)
	}
	if !good {
		why := failPass
		if !ok {
			why = failUnknown
		}
		a.loginFailed(r, keys, why)
	}
	done()
	if !good {
		time.Sleep(300 * time.Millisecond)
		a.renderLogin(w, r, loginData{Next: next, User: name, Error: "Wrong username or password."})
		return
	}
	if u.TOTP != "" {
		// the address is unblocked only at the end of the login, after the code
		a.Limiter.OK(keys[0])
		if err := a.askCode(w, r, u); err != nil {
			a.renderLogin(w, r, loginData{Next: next, Error: "Error: " + err.Error()})
			return
		}
		a.renderLogin(w, r, loginData{Next: next, Code: true})
		return
	}
	a.Limiter.OK(keys...)
	if err := a.startSession(w, r, u); err != nil {
		a.renderLogin(w, r, loginData{Next: next, Error: "Error: " + err.Error()})
		return
	}
	http.Redirect(w, r, next, http.StatusSeeOther)
}

func (a *App) logout(w http.ResponseWriter, r *http.Request) {
	if c, err := r.Cookie(cookieName); err == nil {
		a.Store.DeleteSession(auth.TokenHash(c.Value))
	}
	http.SetCookie(w, &http.Cookie{Name: cookieName, Value: "", Path: "/", MaxAge: -1, HttpOnly: true, SameSite: http.SameSiteStrictMode})
	http.Redirect(w, r, "/login?msg=logout", http.StatusSeeOther)
}

// ---- first setup ----

func (a *App) setupPage(w http.ResponseWriter, r *http.Request) {
	if a.Store.UserCount() > 0 {
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}
	a.renderLogin(w, r, loginData{Setup: true})
}

func (a *App) setupPost(w http.ResponseWriter, r *http.Request) {
	if a.Store.UserCount() > 0 {
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}
	name := strings.TrimSpace(r.FormValue("username"))
	pw := r.FormValue("password")
	fail := func(msg string) { a.renderLogin(w, r, loginData{Setup: true, User: name, Error: msg}) }
	key := clientKey(r)
	done, wait := a.Limiter.Start(key, "setup")
	if wait > 0 {
		fail("Too many failed attempts: try again in a few minutes.")
		return
	}
	code := strings.ToUpper(strings.ReplaceAll(strings.TrimSpace(r.FormValue("code")), " ", ""))
	good := a.SetupCode != "" && code == a.SetupCode
	if !good {
		a.loginFailed(r, []string{key, "setup"}, failSetup)
	}
	done()
	if !good {
		fail(`Wrong code: find it with journalctl -u nodusdns | grep "first setup"`)
		return
	}
	if err := auth.CheckUsername(name); err != nil {
		fail(err.Error())
		return
	}
	if err := auth.CheckPassword(pw, name); err != nil {
		fail(err.Error())
		return
	}
	if pw != r.FormValue("password2") {
		fail("The two passwords do not match.")
		return
	}
	hash, err := auth.Hash(pw)
	if err != nil {
		fail(err.Error())
		return
	}
	id, err := a.Store.AddUser(store.User{Username: name, Pass: hash, Role: store.RoleAdmin})
	if err != nil {
		fail("Error: " + err.Error())
		return
	}
	a.SetupCode = ""
	log.Printf("created the administrator %q", name)
	u, _ := a.Store.UserByID(id)
	if err := a.startSession(w, r, u); err != nil {
		fail(err.Error())
		return
	}
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

// ---- account and users ----

var roleNames = map[string]string{store.RoleAdmin: "Administrator", store.RoleViewer: "Read only"}

type usersData struct {
	Users []store.User
	Me    store.User
	Roles []string
}

// roles: roles that can be given.
func roles() []string {
	return []string{store.RoleAdmin, store.RoleViewer}
}

func validRole(role string) bool {
	for _, r := range roles() {
		if r == role {
			return true
		}
	}
	return false
}

func (a *App) usersPage(w http.ResponseWriter, r *http.Request) {
	me, _ := userFrom(r)
	d := usersData{Me: me, Roles: roles()}
	d.Users, _ = a.Store.Users()
	a.renderTpl(w, r, "settings", "users", "Users", d)
}

const usersPath = "/settings/users"

func (a *App) userAdd(w http.ResponseWriter, r *http.Request) {
	name := strings.TrimSpace(r.FormValue("username"))
	pw := r.FormValue("password")
	role := r.FormValue("role")
	if !validRole(role) {
		back(w, r, usersPath, "Error: invalid role")
		return
	}
	if err := auth.CheckUsername(name); err != nil {
		back(w, r, usersPath, "Error: "+err.Error())
		return
	}
	if err := auth.CheckPassword(pw, name); err != nil {
		back(w, r, usersPath, "Error: "+err.Error())
		return
	}
	hash, err := auth.Hash(pw)
	if err != nil {
		back(w, r, usersPath, "Error: "+err.Error())
		return
	}
	if _, err := a.Store.AddUser(store.User{Username: name, Pass: hash, Role: role}); err != nil {
		if strings.Contains(err.Error(), "UNIQUE") {
			back(w, r, usersPath, "Error: a user already exists "+name)
			return
		}
		back(w, r, usersPath, "Error: "+err.Error())
		return
	}
	back(w, r, usersPath, fmt.Sprintf("User %s created.", name))
}

func (a *App) userUpdate(w http.ResponseWriter, r *http.Request) {
	id, _ := strconv.ParseInt(r.FormValue("id"), 10, 64)
	u, ok := a.Store.UserByID(id)
	if !ok {
		back(w, r, usersPath, "Error: user not found")
		return
	}
	if role := r.FormValue("role"); role != "" && role != u.Role {
		if !validRole(role) {
			back(w, r, usersPath, "Error: invalid role")
			return
		}
		if a.Store.IsLastAdmin(id) {
			back(w, r, usersPath, "Error: it is the last administrator")
			return
		}
		if err := a.Store.UpdateUser(id, role); err != nil {
			back(w, r, usersPath, "Error: "+err.Error())
			return
		}
	}
	if pw := r.FormValue("password"); pw != "" {
		if err := auth.CheckPassword(pw, u.Username); err != nil {
			back(w, r, usersPath, "Error: "+err.Error())
			return
		}
		hash, _ := auth.Hash(pw)
		if err := a.Store.SetPassword(id, hash); err != nil {
			back(w, r, usersPath, "Error: "+err.Error())
			return
		}
	}
	back(w, r, usersPath, fmt.Sprintf("User %s updated.", u.Username))
}

// userReset2FA: for whoever has lost phone and recovery codes.
func (a *App) userReset2FA(w http.ResponseWriter, r *http.Request) {
	u, ok := a.Store.UserByID(formID(r))
	if me, _ := userFrom(r); !ok || u.ID == me.ID {
		back(w, r, usersPath, "Error: for your own user, use Your account")
		return
	}
	if err := a.Store.SetTOTP(u.ID, "", 0, nil); err != nil {
		back(w, r, usersPath, "Error: "+err.Error())
		return
	}
	log.Printf("two-step verification removed from %q by an administrator", u.Username)
	back(w, r, usersPath, fmt.Sprintf("Two-step verification removed for %s.", u.Username))
}

func (a *App) userDelete(w http.ResponseWriter, r *http.Request) {
	id, _ := strconv.ParseInt(r.FormValue("id"), 10, 64)
	if me, _ := userFrom(r); me.ID == id {
		back(w, r, usersPath, "Error: you cannot remove yourself")
		return
	}
	if err := a.Store.DeleteUser(id); err != nil {
		back(w, r, usersPath, "Error: "+err.Error())
		return
	}
	back(w, r, usersPath, "User removed.")
}

func (a *App) accountPage(w http.ResponseWriter, r *http.Request) {
	me, _ := userFrom(r)
	a.renderTpl(w, r, "account", "account", "Your account", struct {
		store.User
		Required, Force bool
	}{me, a.twoFARequired(me), me.TOTP == "" && a.twoFARequired(me)})
}

// accountLang: language chosen by the user (it also stays for the login page).
func (a *App) accountLang(w http.ResponseWriter, r *http.Request) {
	me, _ := userFrom(r)
	l := r.FormValue("language")
	if l != "" && !i18n.Has(l) {
		back(w, r, "/account", "Error: unknown language")
		return
	}
	a.Store.SetSetting("lang:"+strconv.FormatInt(me.ID, 10), l)
	setLangCookie(w, r, l)
	if l == "" {
		l = i18n.Match(r.Header.Get("Accept-Language"))
	}
	back(w, withLang(r, l), "/account", "Language saved.")
}

func (a *App) accountSave(w http.ResponseWriter, r *http.Request) {
	me, _ := userFrom(r)
	key := "u:" + strings.ToLower(me.Username) // the same count as the login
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
	pw := r.FormValue("password")
	if err := auth.CheckPassword(pw, me.Username); err != nil {
		back(w, r, "/account", "Error: "+err.Error())
		return
	}
	if pw != r.FormValue("password2") {
		back(w, r, "/account", "Error: the two passwords do not match")
		return
	}
	hash, _ := auth.Hash(pw)
	if err := a.Store.SetPassword(me.ID, hash); err != nil { // also closes the other sessions
		back(w, r, "/account", "Error: "+err.Error())
		return
	}
	a.startSession(w, r, me)
	back(w, r, "/account", "Password changed: the other sessions have been closed.")
}
