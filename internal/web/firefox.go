package web

// Devices › How to connect them: policies.json for Firefox, for whoever manages
// several computers or wants a setting the user cannot change. It holds only
// DNS over HTTPS (Mozilla DNSOverHTTPS policy).

import (
	"encoding/json"
	"net/http"
	"slices"
	"strconv"
	"strings"

	"nodusdns/internal/listen"
	"nodusdns/internal/store"
)

const firefoxPath = "/settings/devices/policies.json"

// homeNames: the home names, that is local zones, conditional forwards and single
// names. Firefox does not accept private addresses from an encrypted DNS, so
// it must ask the computer's DNS for these. A name covers its subdomains.
func (a *App) homeNames() ([]string, error) {
	set := map[string]bool{}
	add := func(n string) {
		if n = strings.ToLower(strings.Trim(n, ".")); n != "" && !strings.HasSuffix(n, ".arpa") {
			set[n] = true
		}
	}
	zones, err := a.Store.Zones()
	if err != nil {
		return nil, err
	}
	for _, z := range zones {
		add(z.Name)
	}
	conds, err := a.Store.CondZones()
	if err != nil {
		return nil, err
	}
	for _, c := range conds {
		add(c.Zone)
	}
	recs, err := a.Store.LocalRecords()
	if err != nil {
		return nil, err
	}
	for _, r := range recs {
		add(r.Name)
	}
	out := []string{}
	for n := range set {
		covered := false
		for p := n; !covered; {
			_, rest, ok := strings.Cut(p, ".")
			if !ok {
				break
			}
			p, covered = rest, set[rest]
		}
		if !covered {
			out = append(out, n)
		}
	}
	slices.Sort(out)
	return out, nil
}

type firefoxDoH struct {
	Enabled         bool
	ProviderURL     string
	Locked          bool
	ExcludedDomains []string
	Fallback        bool // false = if nodusDNS does not answer Firefox stops
}

// firefoxPolicy: ?device=N puts the ID in the address, fallback=1 lets
// it use the computer's DNS if nodusDNS does not answer, unlocked=1 lets the user change
// the setting. Administrators only: there are IDs and home names.
func (a *App) firefoxPolicy(w http.ResponseWriter, r *http.Request) {
	if u, _ := userFrom(r); u.Role != store.RoleAdmin {
		deny(w, r, http.StatusForbidden, "An administrator is required")
		return
	}
	d := a.deviceInfo()
	if !d.On[listen.DoH] {
		deny(w, r, http.StatusConflict, "This protocol is off in Settings › Protocols")
		return
	}
	p := firefoxDoH{Enabled: true, ProviderURL: d.DoH, Locked: r.FormValue("unlocked") != "1", Fallback: r.FormValue("fallback") == "1"}
	if v := r.FormValue("device"); v != "" && v != "0" {
		id, _ := strconv.ParseInt(v, 10, 64)
		dev, ok := a.Store.Device(id)
		if !ok {
			http.NotFound(w, r)
			return
		}
		p.ProviderURL += "/" + dev.Ident
	}
	var err error
	if p.ExcludedDomains, err = a.homeNames(); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Disposition", `attachment; filename="policies.json"`)
	e := json.NewEncoder(w)
	e.SetEscapeHTML(false)
	e.SetIndent("", "  ")
	e.Encode(map[string]any{"policies": map[string]any{"DNSOverHTTPS": p}})
}
