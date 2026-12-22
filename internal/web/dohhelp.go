package web

// Whoever opens https://server/dns-query with a browser does not find an error but two
// lines explaining what the address is for and where to write it.

import (
	"log"
	"net/http"

	"nodusdns/internal/i18n"
	"nodusdns/internal/store"
)

// DoHHelp: public page, it says nothing about the server.
func (a *App) DoHHelp(w http.ResponseWriter, r *http.Request) {
	lang := a.langFor(r, store.User{})
	h := w.Header()
	h.Set("Content-Type", "text/html; charset=utf-8")
	h.Set("Cache-Control", "no-store")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("X-Robots-Tag", "noindex")
	h.Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
	t := a.pages[lang+"|dohhelp"]
	if t == nil {
		t = a.pages[i18n.Fallback()+"|dohhelp"]
	}
	if err := t.ExecuteTemplate(w, "dohhelp", struct{ Lang, URL string }{lang, "https://" + r.Host + r.URL.Path}); err != nil {
		log.Printf("/dns-query page: %v", err)
	}
}
