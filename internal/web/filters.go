package web

// Blocklist: blocking pause, personal rules, format and update of the
// lists. Backup: export and import of the filters in a readable file.

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"nodusdns/internal/edition"
	"nodusdns/internal/filter"
	"nodusdns/internal/i18n"
	"nodusdns/internal/store"
)

func (a *App) filterRoutes(mux *http.ServeMux) {
	mux.HandleFunc("POST /pause", a.pauseSave)
	mux.HandleFunc("POST "+profPath+"/{id}/pause", a.profPause)
	mux.HandleFunc("POST /blocklist/format", a.sourceFormat)
	mux.HandleFunc("POST /blocklist/interval", a.listInterval)
	mux.HandleFunc("POST /blocklist/rules", a.rulesSave)
	mux.HandleFunc("GET "+backupPath+"/filters", a.filtersExport)
	mux.HandleFunc("POST "+backupPath+"/filters", a.filtersImport)
}

// ---- pause ----

// minutesLeft: minutes left to t, rounded up; 0 if it has passed.
func minutesLeft(t time.Time) int {
	if d := time.Until(t); !t.IsZero() && d > 0 {
		return int((d + time.Minute - 1) / time.Minute)
	}
	return 0
}

func pauseMsg(r *http.Request, min int) string {
	if min == 0 {
		return i18n.N("Blocking is back on (within 5 seconds).")
	}
	return i18n.T(reqLang(r), i18n.N("Blocking paused for %d minutes, then it resumes by itself. Devices may remember a block for another minute."), min)
}

func (a *App) pauseSave(w http.ResponseWriter, r *http.Request) {
	path := "/"
	if r.FormValue("from") == "blocklist" {
		path = "/blocklist"
	}
	min, err := strconv.Atoi(r.FormValue("min"))
	if err == nil {
		err = a.Filter.Pause(min)
	}
	if err != nil {
		back(w, r, path, "Error: "+err.Error())
		return
	}
	back(w, r, path, pauseMsg(r, min))
}

func (a *App) profPause(w http.ResponseWriter, r *http.Request) {
	p, ok := a.Store.Profile(pathID(r))
	if !ok {
		http.NotFound(w, r)
		return
	}
	min, err := strconv.Atoi(r.FormValue("min"))
	if err == nil {
		err = a.Devices.Pause(p.ID, min)
	}
	if err != nil {
		back(w, r, profURL(p.ID), "Error: "+err.Error())
		return
	}
	back(w, r, profURL(p.ID), pauseMsg(r, min))
}

// ---- format, interval, rules ----

type formatItem struct{ ID, Name string }

var listFormats = []formatItem{
	{filter.FormatAuto, i18n.N("automatic")},
	{filter.FormatHosts, i18n.N("hosts file (0.0.0.0 domain)")},
	{filter.FormatDomains, i18n.N("domains only, one per line")},
	{filter.FormatAdblock, i18n.N("AdBlock / AdGuard (||domain^)")},
	{filter.FormatRegex, i18n.N("regular expressions (Pi-hole)")},
}

func (a *App) sourceFormat(w http.ResponseWriter, r *http.Request) {
	f := r.FormValue("format")
	if !filter.ValidFormat(f) {
		back(w, r, "/blocklist", "Error: unknown format")
		return
	}
	if err := a.Store.SetSourceFormat(formID(r), f); err != nil {
		back(w, r, "/blocklist", "Error: "+err.Error())
		return
	}
	a.Filter.RebuildAsync()
	back(w, r, "/blocklist", "Format saved, lists being updated.")
}

func (a *App) listInterval(w http.ResponseWriter, r *http.Request) {
	n, err := strconv.Atoi(r.FormValue("hours"))
	if err == nil {
		err = a.Filter.SetInterval(n)
	}
	if err != nil {
		back(w, r, "/blocklist", "Error: invalid interval")
		return
	}
	back(w, r, "/blocklist", "Saved.")
}

// intervals: the choices, plus the one of config.yaml if different.
func (a *App) intervals() []int {
	out := slices.Clone(filter.IntervalChoices)
	if n := a.Filter.IntervalHours(); !slices.Contains(out, n) {
		out = append([]int{n}, out...)
	}
	return out
}

func (a *App) rulesSave(w http.ResponseWriter, r *http.Request) {
	bad, err := a.Filter.SetRules(r.FormValue("rules"))
	switch {
	case err != nil:
		back(w, r, rulesPath, "Error: "+err.Error())
	case len(bad) > 0:
		n := len(bad)
		if n > 5 {
			bad = append(bad[:5], "…")
		}
		back(w, r, rulesPath, i18n.T(reqLang(r), i18n.N("Saved. Lines I do not understand (%d), not in effect: %s"), n, strings.Join(bad, "  ")))
	default:
		back(w, r, rulesPath, "Rules saved.")
	}
}

// ---- export and import ----

const (
	filterFormat  = 1
	maxFilterFile = 16 << 20
)

// filterFile: everything about the filters, without accounts, devices,
// addresses of this server or secrets.
type filterFile struct {
	App        string            `json:"app"`
	Type       string            `json:"type"`
	Format     int               `json:"format"`
	Created    time.Time         `json:"created"`
	Lists      []filterList      `json:"lists"`
	Block      []string          `json:"block"`
	Allow      []string          `json:"allow"`
	Rules      string            `json:"rules"`
	Services   []string          `json:"services"`
	Safe       map[string]string `json:"safe_search"`
	AntiBypass bool              `json:"anti_bypass"`
	CNAME      bool              `json:"block_cname"`
	Rebind     bool              `json:"anti_rebinding"`
	RebindOK   []string          `json:"rebinding_allowed"`
	Mode       string            `json:"answer"`
	Hours      int               `json:"update_hours"`
	Limit      int               `json:"domain_limit"`
	Page       blockPageConf     `json:"block_page"`
}

type filterList struct {
	Name    string `json:"name"`
	URL     string `json:"url"`
	Format  string `json:"format,omitempty"`
	Enabled bool   `json:"enabled"`
}

const filterType = "filters"

func (a *App) filtersExport(w http.ResponseWriter, r *http.Request) {
	src, err := a.Store.Sources()
	if err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	f := filterFile{App: edition.Product, Type: filterType, Format: filterFormat, Created: time.Now().UTC().Truncate(time.Second),
		Rules: a.Filter.Rules(), Safe: map[string]string{}, AntiBypass: a.Filter.AntiBypass(),
		CNAME: a.Filter.Option(filter.OptCNAME), Rebind: a.Filter.Option(filter.OptRebind), RebindOK: a.Filter.RebindOK(),
		Mode: a.Filter.Mode(), Hours: a.Filter.IntervalHours(), Limit: a.Filter.LimitSetting(), Page: a.blockPageConf()}
	for _, s := range src {
		f.Lists = append(f.Lists, filterList{s.Name, s.URL, s.Format, s.Enabled})
	}
	f.Block, _ = a.Store.Custom("block")
	f.Allow, _ = a.Store.Custom("allow")
	svc, _ := a.Store.EnabledServices()
	for id := range svc {
		f.Services = append(f.Services, id)
	}
	slices.Sort(f.Services)
	for _, e := range filter.SafeEngines {
		f.Safe[e.ID] = a.Filter.SafeSetting(e.ID)
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Content-Disposition", `attachment; filename="nodusdns-filters-`+time.Now().Format("20060102")+`.json"`)
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", " ")
	if err := enc.Encode(f); err != nil {
		log.Printf("filter export: %v", err)
	}
}

func (a *App) filtersImport(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, maxFilterFile)
	file, _, err := r.FormFile("file")
	if err != nil {
		back(w, r, backupPath, "Error: choose the filter file")
		return
	}
	defer file.Close()
	b, err := io.ReadAll(file)
	var f filterFile
	if err != nil || json.Unmarshal(b, &f) != nil || f.App != edition.Product || f.Type != filterType {
		back(w, r, backupPath, "Error: this is not a filter file exported by nodusDNS")
		return
	}
	if f.Format > filterFormat {
		back(w, r, backupPath, "Error: file made with a newer version of nodusDNS, update the app first")
		return
	}
	// to be able to go back
	if _, err := a.Backup.Auto(i18n.N("before the import")); err != nil {
		back(w, r, backupPath, "Error: "+err.Error())
		return
	}
	skipped, err := a.applyFilters(f, r.FormValue("replace") == "1")
	a.Filter.RebuildAsync()
	switch {
	case err != nil:
		back(w, r, backupPath, "Error: "+err.Error())
	case skipped > 0:
		back(w, r, backupPath, i18n.T(reqLang(r), i18n.N("Filters imported, lists being updated. Entries discarded because invalid: %d"), skipped))
	default:
		back(w, r, backupPath, "Filters imported, lists being updated.")
	}
}

// applyFilters: with replace the file takes the place of the current filters,
// otherwise its lists, rules and services are added and the rest does not change.
// Returns how many entries of the file were not valid.
func (a *App) applyFilters(f filterFile, replace bool) (skipped int, err error) {
	keep := func(e error) { // the first error, without stopping halfway
		if err == nil && e != nil {
			err = e
		}
	}
	// lists
	inFile := map[string]bool{}
	for _, l := range f.Lists {
		u, e := url.Parse(l.URL)
		if e != nil || u.Scheme != "https" && u.Scheme != "http" || u.Host == "" || !filter.ValidFormat(l.Format) {
			skipped++
			continue
		}
		inFile[l.URL] = true
		id := a.Store.SourceIDByURL(l.URL)
		if id == 0 {
			name := strings.TrimSpace(l.Name)
			e := a.Store.AddSource(name, u.Host, l.URL)
			if errors.Is(e, store.ErrSourceName) {
				e = a.Store.AddSource("", name, l.URL)
			}
			if e != nil {
				keep(e)
				continue
			}
			id = a.Store.SourceIDByURL(l.URL)
			keep(a.Store.SetSourceFormat(id, l.Format))
			keep(a.Store.SetSourceEnabled(id, l.Enabled))
			continue
		}
		if replace {
			keep(a.Store.SetSourceFormat(id, l.Format))
		}
		if replace || l.Enabled {
			keep(a.Store.SetSourceEnabled(id, l.Enabled))
		}
	}
	if replace {
		src, e := a.Store.Sources()
		keep(e)
		for _, s := range src {
			if inFile[s.URL] {
				continue
			}
			if s.Builtin {
				keep(a.Store.SetSourceEnabled(s.ID, false))
			} else {
				keep(a.Store.DeleteSource(s.ID))
			}
		}
	}
	// personal blocks, exceptions and rules
	for kind, list := range map[string][]string{"block": f.Block, "allow": f.Allow} {
		if replace {
			old, _ := a.Store.Custom(kind)
			for _, d := range old {
				keep(a.Store.DeleteCustom(d, kind))
			}
		}
		for _, x := range list {
			d, ok := filter.NormDomain(x)
			if !ok {
				skipped++
				continue
			}
			keep(a.Store.AddCustom(d, kind))
		}
	}
	rules := f.Rules
	if !replace {
		rules = a.Filter.Rules()
		have := strings.Split(rules, "\n")
		for l := range strings.Lines(f.Rules) {
			if l = strings.TrimSpace(l); l != "" && !slices.Contains(have, l) {
				rules = strings.TrimSuffix(rules, "\n") + "\n" + l
			}
		}
	}
	bad, e := a.Filter.SetRules(rules)
	keep(e)
	skipped += len(bad)
	// services
	on, _ := a.Store.EnabledServices()
	if replace {
		on = map[string]bool{}
	}
	for _, id := range f.Services {
		on[id] = true
	}
	ids := make([]string, 0, len(on))
	for id := range on {
		ids = append(ids, id)
	}
	keep(a.Store.SetServices(ids))
	if !replace {
		return skipped, err
	}
	// the rest are single choices: only when replacing
	keep(a.Filter.SetAntiBypass(f.AntiBypass))
	keep(a.Filter.SetOption(filter.OptCNAME, f.CNAME))
	keep(a.Filter.SetOption(filter.OptRebind, f.Rebind))
	badNames, e := a.Filter.SetRebindOK(strings.Join(f.RebindOK, "\n"))
	keep(e)
	skipped += len(badNames)
	for _, eng := range filter.SafeEngines {
		if m, ok := f.Safe[eng.ID]; ok && m != a.Filter.SafeSetting(eng.ID) {
			if a.Filter.SetSafe(eng.ID, m) != nil {
				skipped++
			}
		}
	}
	if f.Hours != a.Filter.IntervalHours() && a.Filter.SetInterval(f.Hours) != nil {
		skipped++
	}
	if a.Filter.SetLimit(f.Limit) != nil {
		skipped++
	}
	keep(a.saveBlockPage(f.Page))
	if a.Filter.SetMode(f.Mode) != nil {
		skipped++
	}
	return skipped, err
}

// hoursText: an interval in words.
func hoursText(lang string, h int) string {
	switch {
	case h == 0:
		return i18n.T(lang, i18n.N("never, only by hand"))
	case h == 24:
		return i18n.T(lang, i18n.N("every day"))
	case h%24 == 0:
		return i18n.T(lang, i18n.N("every %s days"), fmt.Sprint(h/24))
	}
	return i18n.T(lang, i18n.N("every %s hours"), fmt.Sprint(h))
}
