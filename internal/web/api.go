package web

// REST API (/api/v1): JSON, with a token in the Authorization header.
// Only /metrics answers with text (metrics.go).
// It does not use the panel cookies. Described in the manual (09-api.md).

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"nodusdns/internal/auth"
	"nodusdns/internal/edition"
	"nodusdns/internal/filter"
	"nodusdns/internal/health"
	"nodusdns/internal/i18n"
	"nodusdns/internal/store"
)

const (
	apiPrefix   = "/api/v1/"
	tokenPrefix = "nd_"
	tokensPath  = secPath + "/token"
	maxTokens   = 50
)

func apiJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(v)
}

// apiError: code stays the same in every language, the message is translated.
func apiError(w http.ResponseWriter, r *http.Request, status int, code, text string) {
	apiJSON(w, status, map[string]string{"error": code, "message": i18n.T(reqLang(r), text)})
}

func apiFailed(w http.ResponseWriter, err error) {
	apiJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal", "message": err.Error()})
}

// apiServe checks the token and passes the request to h. A valid token
// always gets in; whoever tries wrong ones is slowed down as at login.
func (a *App) apiServe(w http.ResponseWriter, r *http.Request, h http.Handler) {
	scheme, v, _ := strings.Cut(r.Header.Get("Authorization"), " ")
	v = strings.TrimSpace(v)
	if !strings.EqualFold(scheme, "Bearer") || v == "" {
		w.Header().Set("WWW-Authenticate", "Bearer")
		apiError(w, r, http.StatusUnauthorized, "unauthorized", i18n.N("A valid token is required"))
		return
	}
	tok, ok := a.Store.APITokenByHash(auth.TokenHash(v))
	if !ok {
		key := "api:" + clientKey(r)
		if a.Limiter.Wait(key) > 0 {
			apiError(w, r, http.StatusTooManyRequests, "too_many_requests", i18n.N("Too many attempts with a wrong token: try again later"))
			return
		}
		a.loginFailed(r, []string{key}, failToken)
		w.Header().Set("WWW-Authenticate", "Bearer")
		apiError(w, r, http.StatusUnauthorized, "unauthorized", i18n.N("A valid token is required"))
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead && !tok.Full {
		apiError(w, r, http.StatusForbidden, "read_only", i18n.N("This token is read-only"))
		return
	}
	h.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), apiTokenKey{}, tok)))
}

type apiTokenKey struct{}

// apiToken: name and type of the token in use, so a program (e.g. Home
// Assistant) knows whether it can give commands without having to try one.
func apiToken(w http.ResponseWriter, r *http.Request) {
	tok, _ := r.Context().Value(apiTokenKey{}).(store.APIToken)
	apiJSON(w, http.StatusOK, struct {
		Name string `json:"name"`
		Full bool   `json:"full"`
	}{tok.Name, tok.Full})
}

func (a *App) apiHandler() http.Handler {
	m := http.NewServeMux()
	m.HandleFunc(apiPrefix, func(w http.ResponseWriter, r *http.Request) {
		apiError(w, r, http.StatusNotFound, "not_found", i18n.N("This address does not exist"))
	})
	m.HandleFunc("GET /api/v1/status", a.apiStatus)
	m.HandleFunc("GET /api/v1/token", apiToken)
	m.HandleFunc("GET /api/v1/stats", func(w http.ResponseWriter, r *http.Request) {
		apiJSON(w, http.StatusOK, a.Stats.Snapshot(a.TopN))
	})
	m.HandleFunc("GET /api/v1/metrics", a.apiMetrics)
	m.HandleFunc("GET /api/v1/check", a.apiCheck)
	m.HandleFunc("GET /api/v1/services", a.apiServices)
	m.HandleFunc("GET /api/v1/lists", a.apiLists)
	m.HandleFunc("GET /api/v1/devices", a.apiDevices)
	m.HandleFunc("POST /api/v1/pause", a.apiPause)
	m.HandleFunc("DELETE /api/v1/pause", a.apiResume)
	m.HandleFunc("PUT /api/v1/services/{id}", a.apiService)
	m.HandleFunc("POST /api/v1/lists/refresh", func(w http.ResponseWriter, r *http.Request) {
		a.Filter.UpdateAsync()
		apiJSON(w, http.StatusAccepted, map[string]bool{"updating": true})
	})
	for name, kind := range map[string]string{"blocks": "block", "allows": "allow"} {
		m.HandleFunc("GET /api/v1/"+name, func(w http.ResponseWriter, r *http.Request) { a.apiCustom(w, kind) })
		m.HandleFunc("POST /api/v1/"+name, func(w http.ResponseWriter, r *http.Request) { a.apiCustomAdd(w, r, kind) })
		m.HandleFunc("DELETE /api/v1/"+name+"/{domain}", func(w http.ResponseWriter, r *http.Request) { a.apiCustomDelete(w, r, kind) })
	}
	return m
}

// apiBody reads the JSON of the request into v; false = it has already answered.
func apiBody(w http.ResponseWriter, r *http.Request, v any) bool {
	d := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10))
	d.DisallowUnknownFields()
	err := d.Decode(v)
	if err == nil && !errors.Is(d.Decode(&struct{}{}), io.EOF) {
		err = errors.New("extra data")
	}
	if err != nil {
		apiError(w, r, http.StatusBadRequest, "invalid_json", i18n.N("The request body is not the expected JSON"))
		return false
	}
	return true
}

// apiTime: date for the JSON, null if missing.
func apiTime(t time.Time) *time.Time {
	if t.IsZero() {
		return nil
	}
	t = t.UTC().Truncate(time.Second)
	return &t
}

type apiPauseState struct {
	Paused bool       `json:"paused"`
	Until  *time.Time `json:"until"`
}

func (a *App) pauseState() apiPauseState {
	t := a.Filter.PausedUntil()
	return apiPauseState{!t.IsZero(), apiTime(t)}
}

func (a *App) apiStatus(w http.ResponseWriter, r *http.Request) {
	type check struct {
		ID     string `json:"id"`
		Name   string `json:"name"`
		OK     bool   `json:"ok"`
		Warn   bool   `json:"warn"` // not ok, but only to check
		Detail string `json:"detail"`
	}
	out := struct {
		Version  string        `json:"version"`
		OK       bool          `json:"ok"`
		Pause    apiPauseState `json:"pause"`
		Domains  int           `json:"domains"`
		Updating bool          `json:"updating"`
		Checks   []check       `json:"checks"`
		// null = no certificate, or space that cannot be read
		CertExpires *time.Time `json:"cert_expires"`
		DiskFree    *uint64    `json:"disk_free"` // bytes, in the data folder
	}{Version: edition.Version, OK: true, Pause: a.pauseState(), Checks: []check{}}
	st := a.Filter.Status()
	out.Domains, out.Updating = st.BlockKeys, st.Running
	if a.Health != nil {
		cs, _ := a.Health.Checks()
		for _, c := range cs {
			out.OK = out.OK && (c.OK || c.Warn)
			out.Checks = append(out.Checks, check{c.ID, c.Name, c.OK, c.Warn, c.Detail})
		}
	}
	if a.Certs != nil {
		if c := a.Certs.Current(); c.OK {
			out.CertExpires = apiTime(c.NotAfter)
		}
	}
	if free, _, err := health.DiskFree(a.Listen.Dir); err == nil {
		out.DiskFree = &free
	}
	apiJSON(w, http.StatusOK, out)
}

func (a *App) apiCheck(w http.ResponseWriter, r *http.Request) {
	res := a.Filter.Check(strings.TrimSpace(r.URL.Query().Get("domain")))
	if !res.Valid {
		apiError(w, r, http.StatusBadRequest, "invalid_domain", i18n.N("The domain is not valid"))
		return
	}
	if res.Reasons == nil {
		res.Reasons = []string{}
	}
	apiJSON(w, http.StatusOK, struct {
		Domain    string   `json:"domain"`
		Blocked   bool     `json:"blocked"`
		Reasons   []string `json:"reasons"`
		AllowedBy string   `json:"allowed_by,omitempty"`
	}{res.Domain, res.Blocked, res.Reasons, res.AllowBy})
}

func (a *App) apiPause(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Minutes int `json:"minutes"`
	}
	if !apiBody(w, r, &in) {
		return
	}
	if !slices.Contains(filter.PauseChoices, in.Minutes) {
		apiError(w, r, http.StatusBadRequest, "invalid_minutes", i18n.N("The pause can last 5, 30 or 60 minutes"))
		return
	}
	if err := a.Filter.Pause(in.Minutes); err != nil {
		apiFailed(w, err)
		return
	}
	apiJSON(w, http.StatusOK, a.pauseState())
}

func (a *App) apiResume(w http.ResponseWriter, r *http.Request) {
	if err := a.Filter.Pause(0); err != nil {
		apiFailed(w, err)
		return
	}
	apiJSON(w, http.StatusOK, a.pauseState())
}

// ---- blocks and exceptions ----

func (a *App) apiCustom(w http.ResponseWriter, kind string) {
	ds, err := a.Store.Custom(kind)
	if err != nil {
		apiFailed(w, err)
		return
	}
	if ds == nil {
		ds = []string{}
	}
	apiJSON(w, http.StatusOK, map[string][]string{"domains": ds})
}

func (a *App) apiCustomAdd(w http.ResponseWriter, r *http.Request, kind string) {
	var in struct {
		Domain string `json:"domain"`
	}
	if !apiBody(w, r, &in) {
		return
	}
	d, ok := filter.NormDomain(in.Domain)
	if !ok {
		apiError(w, r, http.StatusBadRequest, "invalid_domain", i18n.N("The domain is not valid"))
		return
	}
	if err := a.Store.AddCustom(d, kind); err != nil {
		apiFailed(w, err)
		return
	}
	a.Filter.RebuildAsync()
	apiJSON(w, http.StatusCreated, map[string]string{"domain": d})
}

func (a *App) apiCustomDelete(w http.ResponseWriter, r *http.Request, kind string) {
	d, _ := filter.NormDomain(r.PathValue("domain"))
	ds, err := a.Store.Custom(kind)
	if err == nil && !slices.Contains(ds, d) {
		apiError(w, r, http.StatusNotFound, "not_found", i18n.N("This domain is not in the list"))
		return
	}
	if err == nil {
		err = a.Store.DeleteCustom(d, kind)
	}
	if err != nil {
		apiFailed(w, err)
		return
	}
	a.Filter.RebuildAsync()
	w.WriteHeader(http.StatusNoContent)
}

// ---- services, lists, devices ----

type apiSvc struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Group   string `json:"group"`
	Blocked bool   `json:"blocked"`
}

func (a *App) apiServices(w http.ResponseWriter, r *http.Request) {
	on, err := a.Store.EnabledServices()
	if err != nil {
		apiFailed(w, err)
		return
	}
	out := []apiSvc{}
	for _, s := range a.Filter.Services() {
		out = append(out, apiSvc{s.ID, s.Name, s.Group, on[s.ID]})
	}
	apiJSON(w, http.StatusOK, map[string]any{"services": out})
}

func (a *App) apiService(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Blocked *bool `json:"blocked"`
	}
	if !apiBody(w, r, &in) {
		return
	}
	if in.Blocked == nil {
		apiError(w, r, http.StatusBadRequest, "invalid_json", i18n.N("The request body is not the expected JSON"))
		return
	}
	for _, s := range a.Filter.Services() {
		if s.ID != r.PathValue("id") {
			continue
		}
		if err := a.Store.SetService(s.ID, *in.Blocked); err != nil {
			apiFailed(w, err)
			return
		}
		a.Filter.RebuildAsync()
		apiJSON(w, http.StatusOK, apiSvc{s.ID, s.Name, s.Group, *in.Blocked})
		return
	}
	apiError(w, r, http.StatusNotFound, "not_found", i18n.N("This service does not exist"))
}

func (a *App) apiLists(w http.ResponseWriter, r *http.Request) {
	src, err := a.Store.Sources()
	if err != nil {
		apiFailed(w, err)
		return
	}
	type list struct {
		Name    string `json:"name"`
		URL     string `json:"url"`
		Enabled bool   `json:"enabled"`
		Domains int    `json:"domains"`
		Error   string `json:"error,omitempty"`
	}
	out := []list{}
	for _, s := range src {
		out = append(out, list{s.Name, s.URL, s.Enabled, s.Domains, s.Error})
	}
	st := a.Filter.Status()
	apiJSON(w, http.StatusOK, map[string]any{"updated": apiTime(st.LastUpdate), "updating": st.Running, "lists": out})
}

// apiDevices: without the IDs, which count as passwords.
func (a *App) apiDevices(w http.ResponseWriter, r *http.Request) {
	devs, err := a.Store.Devices()
	if err != nil {
		apiFailed(w, err)
		return
	}
	labels, profiles := map[int64]string{}, map[int64]string{}
	ls, _ := a.Store.Labels()
	for _, l := range ls {
		labels[l.ID] = l.Name
	}
	ps, _ := a.Store.Profiles()
	for _, p := range ps {
		profiles[p.ID] = p.Name
	}
	type dev struct {
		Name     string     `json:"name"`
		Enabled  bool       `json:"enabled"`
		Label    string     `json:"label"`
		Profile  string     `json:"profile"`
		LastSeen *time.Time `json:"last_seen"`
	}
	out := []dev{}
	for _, d := range devs {
		seen, _ := a.Devices.Clients.LastSeen(d.ID)
		out = append(out, dev{d.Name, d.Enabled, labels[d.Label], profiles[d.Profile], apiTime(seen)})
	}
	apiJSON(w, http.StatusOK, map[string]any{"devices": out})
}

// ---- Settings › Security: tokens ----

// tokenAdd creates a token and shows it on a page of its own: it is not shown again.
func (a *App) tokenAdd(w http.ResponseWriter, r *http.Request) {
	name := strings.TrimSpace(r.FormValue("name"))
	if name == "" || utf8.RuneCountInString(name) > 64 {
		back(w, r, secPath, "Error: give the token a name (64 characters at most)")
		return
	}
	if ts, err := a.Store.APITokens(); err != nil || len(ts) >= maxTokens {
		back(w, r, secPath, "Error: too many tokens, revoke the ones you don't use")
		return
	}
	tok, _, err := auth.NewToken()
	if err == nil {
		tok = tokenPrefix + tok
		err = a.Store.AddAPIToken(name, auth.TokenHash(tok), r.FormValue("full") == "1")
	}
	if err != nil {
		back(w, r, secPath, "Error: "+err.Error())
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	a.renderTpl(w, r, "settings", "token", "Token created", struct{ Name, Token, Host string }{name, tok, r.Host})
}

func (a *App) tokenDelete(w http.ResponseWriter, r *http.Request) {
	if err := a.Store.DeleteAPIToken(formID(r)); err != nil {
		back(w, r, secPath, "Error: "+err.Error())
		return
	}
	back(w, r, secPath, "Token revoked.")
}
