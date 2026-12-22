package web

// Language of the pages: the one chosen by the user (Your account), then the
// nd_lang cookie, then the browser one (Accept-Language), then English.

import (
	"context"
	"encoding/json"
	"io/fs"
	"net/http"
	"regexp"
	"strconv"
	"strings"

	"nodusdns/internal/i18n"
	"nodusdns/internal/realip"
	"nodusdns/internal/store"
)

type langKey struct{}

const langCookie = "nd_lang"

// reqLang: the language of the request.
func reqLang(r *http.Request) string {
	if l, ok := r.Context().Value(langKey{}).(string); ok {
		return l
	}
	return i18n.Match(r.Header.Get("Accept-Language"))
}

func withLang(r *http.Request, l string) *http.Request {
	return r.WithContext(context.WithValue(r.Context(), langKey{}, l))
}

func (a *App) langFor(r *http.Request, u store.User) string {
	if u.ID != 0 {
		if l := a.Store.Setting("lang:"+strconv.FormatInt(u.ID, 10), ""); l != "" && i18n.Has(l) {
			return l
		}
	}
	if c, err := r.Cookie(langCookie); err == nil && i18n.Has(c.Value) {
		return c.Value
	}
	return i18n.Match(r.Header.Get("Accept-Language"))
}

func setLangCookie(w http.ResponseWriter, r *http.Request, l string) {
	c := &http.Cookie{Name: langCookie, Value: l, Path: "/", HttpOnly: true, Secure: realip.Secure(r),
		SameSite: http.SameSiteLaxMode, MaxAge: 365 * 24 * 3600}
	if l == "" {
		c.MaxAge = -1
	}
	http.SetCookie(w, c)
}

// loginLang: language chosen on the login page (cookie only).
func (a *App) loginLang(w http.ResponseWriter, r *http.Request) {
	l := r.FormValue("language")
	if l != "" && !i18n.Has(l) {
		l = ""
	}
	setLangCookie(w, r, l)
	http.Redirect(w, r, "/login", http.StatusSeeOther)
}

var jsKeyRe = regexp.MustCompile(`\btr\('((?:[^'\\]|\\.)*)'\)`)

// jsKeys: the texts that app.js passes to tr('...').
func jsKeys() []string {
	b, _ := fs.ReadFile(staticFS, "static/app.js")
	var out []string
	for _, m := range jsKeyRe.FindAllStringSubmatch(string(b), -1) {
		out = append(out, strings.ReplaceAll(m[1], `\'`, "'"))
	}
	return out
}

// jsTexts: translations of the app.js texts in the language of the request (JSON).
func (a *App) jsTexts(r *http.Request) string {
	l := reqLang(r)
	if l == i18n.Base {
		return ""
	}
	m := map[string]string{}
	for _, k := range a.jsKeys {
		if v := i18n.T(l, k); v != k && v != i18n.T(i18n.Base, k) {
			m[k] = v
		}
	}
	b, _ := json.Marshal(m)
	return string(b)
}
