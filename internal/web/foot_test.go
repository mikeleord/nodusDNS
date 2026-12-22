package web

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// With both logs off the sidebar says what is saved: the totals go to disk
// (tables daily and halfhours), so it must not say "in memory only".
func TestFootNoLogs(t *testing.T) {
	e := newEnv(t)
	for lang, want := range map[string]string{
		"en": "No queries recorded.<br>Totals are saved, without domains.",
		"it": "Nessuna richiesta registrata.<br>Si salvano i totali, senza domini.",
		"ro": "Nicio cerere înregistrată.<br>Se salvează totalurile, fără domenii.",
	} {
		r := httptest.NewRequest("GET", "/", nil)
		r.Header.Set("Accept-Language", lang)
		r.AddCookie(&http.Cookie{Name: cookieName, Value: e.cookie})
		w := httptest.NewRecorder()
		e.h.ServeHTTP(w, r)
		if !strings.Contains(w.Body.String(), want) {
			t.Errorf("%s: missing %q", lang, want)
		}
	}
}
