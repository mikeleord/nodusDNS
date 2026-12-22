package web

// Manual: chapters embedded in the binary (internal/manual). All users
// see it, read-only ones too.

import (
	"net/http"

	"nodusdns/internal/manual"
)

type manualData struct {
	Chapters   []manual.Chapter
	Cur        *manual.Chapter // nil = index
	Prev, Next *manual.Chapter
	Lang       string // language of the texts
	Other      bool   // the manual is not there yet in the page language
}

func (a *App) manualData(w http.ResponseWriter, r *http.Request) (manualData, bool) {
	cs, lang, err := manual.Load(reqLang(r))
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return manualData{}, false
	}
	return manualData{Chapters: cs, Lang: lang, Other: lang != reqLang(r)}, true
}

func (a *App) manualIndex(w http.ResponseWriter, r *http.Request) {
	if d, ok := a.manualData(w, r); ok {
		a.render(w, r, "manual", d)
	}
}

func (a *App) manualPage(w http.ResponseWriter, r *http.Request) {
	d, ok := a.manualData(w, r)
	if !ok {
		return
	}
	for i := range d.Chapters {
		if d.Chapters[i].Slug != r.PathValue("chapter") {
			continue
		}
		d.Cur = &d.Chapters[i]
		if i > 0 {
			d.Prev = &d.Chapters[i-1]
		}
		if i+1 < len(d.Chapters) {
			d.Next = &d.Chapters[i+1]
		}
		a.render(w, r, "manual", d)
		return
	}
	http.NotFound(w, r)
}
