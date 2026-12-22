package web

import (
	"fmt"
	"net/http"
	"net/netip"
	"nodusdns/internal/i18n"
	"strconv"
	"strings"

	"nodusdns/internal/resolver"
	"nodusdns/internal/store"
)

const zonesPath = "/resolution/local-zones"

type localZonesData struct {
	Zones   []store.Zone
	Records []store.LocalRecord
}

func (a *App) localZonesPage(w http.ResponseWriter, r *http.Request) {
	var d localZonesData
	d.Zones, _ = a.Store.Zones()
	d.Records, _ = a.Store.LocalRecords()
	a.renderTpl(w, r, "resolution", "localzones", "Local zones", d)
}

func ttlValue(s string, def int) (int, bool) {
	s = strings.TrimSpace(s)
	if s == "" {
		return def, true
	}
	n, err := strconv.Atoi(s)
	return n, err == nil
}

func (a *App) localZoneAdd(w http.ResponseWriter, r *http.Request) {
	z, err := resolver.CheckZoneName(r.FormValue("zone"))
	if err != nil {
		back(w, r, zonesPath, "Error: "+err.Error())
		return
	}
	conds, _ := a.Store.CondZones()
	for _, c := range conds {
		if c.Zone == z {
			back(w, r, zonesPath, fmt.Sprintf("Error: %s is already a conditional forwarder", z))
			return
		}
	}
	if err := a.Store.AddZone(z, 300); err != nil {
		back(w, r, zonesPath, "Error: zone already present")
		return
	}
	// starting record: the root points to nodusDNS
	if ip := a.DNSAddr; ip != "" && r.FormValue("starter") == "1" {
		a.Store.SaveZoneRecord(store.ZoneRecord{Zone: z, Host: "@", Type: "A", Value: ip})
	}
	a.applyTo(w, r, zonesPath+"/"+z, fmt.Sprintf("Zone %s created.", z), func() { a.Store.DeleteZone(z) }, z)
}

func (a *App) localZoneDelete(w http.ResponseWriter, r *http.Request) {
	z := r.FormValue("zone")
	a.Store.DeleteZone(z)
	a.applyTo(w, r, zonesPath, fmt.Sprintf("Zone %s deleted.", z), nil, z)
}

type zoneData struct {
	Zone    store.Zone
	Records []store.ZoneRecord
	Types   any
	NSAddr  string
	HasNS   bool
	File    string
	Shadow  []store.LocalRecord // single names that win over the zone records
}

func (a *App) zoneOr404(w http.ResponseWriter, r *http.Request) (store.Zone, bool) {
	z, ok := a.Store.Zone(r.PathValue("zone"))
	if !ok {
		http.NotFound(w, r)
	}
	return z, ok
}

func (a *App) localZonePage(w http.ResponseWriter, r *http.Request) {
	z, ok := a.zoneOr404(w, r)
	if !ok {
		return
	}
	d := zoneData{Zone: z, Types: resolver.ZoneTypes, NSAddr: a.DNSAddr}
	d.Records, _ = a.Store.ZoneRecords(z.Name)
	for _, x := range d.Records {
		if x.Host == "ns" && !x.Disabled {
			d.HasNS = true
		}
	}
	d.File = resolver.ZoneFile(z, d.Records, a.DNSAddr, nil)
	singles, _ := a.Store.LocalRecords()
	for _, l := range singles {
		if l.Name == z.Name || strings.HasSuffix(l.Name, "."+z.Name) {
			d.Shadow = append(d.Shadow, l)
		}
	}
	a.renderTpl(w, r, "resolution", "zone", z.Name, d)
}

func (a *App) localZoneTTL(w http.ResponseWriter, r *http.Request) {
	z, ok := a.zoneOr404(w, r)
	if !ok {
		return
	}
	path := zonesPath + "/" + z.Name
	ttl, ok := ttlValue(r.FormValue("ttl"), 300)
	if !ok || ttl < 30 || ttl > 604800 {
		back(w, r, path, "Error: TTL between 30 seconds and 7 days")
		return
	}
	a.Store.SetZoneTTL(z.Name, ttl)
	a.applyTo(w, r, path, "Zone TTL saved.", func() { a.Store.SetZoneTTL(z.Name, z.TTL) }, z.Name)
}

func (a *App) zoneRecSave(w http.ResponseWriter, r *http.Request) {
	z, ok := a.zoneOr404(w, r)
	if !ok {
		return
	}
	path := zonesPath + "/" + z.Name
	atoi := func(k string) int { n, _ := strconv.Atoi(strings.TrimSpace(r.FormValue(k))); return n }
	ttl, ok := ttlValue(r.FormValue("ttl"), 0)
	if !ok {
		back(w, r, path, "Error: invalid TTL")
		return
	}
	rec := store.ZoneRecord{ID: formID(r), Zone: z.Name, Host: r.FormValue("host"), Type: r.FormValue("type"),
		Value: r.FormValue("value"), Prio: atoi("prio"), Weight: atoi("weight"), Port: atoi("port"), TTL: ttl}
	var old *store.ZoneRecord
	if rec.ID != 0 {
		o, ok := a.Store.ZoneRecord(rec.ID)
		if !ok || o.Zone != z.Name {
			back(w, r, path, "Error: record not found")
			return
		}
		old = &o
		rec.Disabled = o.Disabled
	}
	ext, err := resolver.CheckExt(strings.ToUpper(strings.TrimSpace(rec.Type)), r.FormValue("ext"), r.FormValue("extip"))
	if err != nil {
		back(w, r, path, "Error: "+err.Error())
		return
	}
	rec.Ext = ext
	others, _ := a.Store.ZoneRecords(z.Name)
	rec, err = resolver.CheckZoneRecord(rec, others)
	if err != nil {
		back(w, r, path, "Error: "+err.Error())
		return
	}
	id, err := a.Store.SaveZoneRecord(rec)
	if err != nil {
		back(w, r, path, "Error: record already present")
		return
	}
	msg := "Record added."
	undo := func() { a.Store.DeleteZoneRecord(id) }
	if old != nil {
		msg = "Record changed."
		undo = func() { a.Store.SaveZoneRecord(*old) }
	}
	a.applyTo(w, r, path, msg, undo, z.Name)
}

func (a *App) zoneRecDelete(w http.ResponseWriter, r *http.Request) {
	z, ok := a.zoneOr404(w, r)
	if !ok {
		return
	}
	path := zonesPath + "/" + z.Name
	if o, ok := a.Store.ZoneRecord(formID(r)); ok && o.Zone == z.Name {
		a.Store.DeleteZoneRecord(o.ID)
	}
	a.applyTo(w, r, path, "Record deleted.", nil, z.Name)
}

func (a *App) zoneRecToggle(w http.ResponseWriter, r *http.Request) {
	z, ok := a.zoneOr404(w, r)
	if !ok {
		return
	}
	path := zonesPath + "/" + z.Name
	o, ok := a.Store.ZoneRecord(formID(r))
	if !ok || o.Zone != z.Name {
		back(w, r, path, "Error: record not found")
		return
	}
	off := r.FormValue("on") != "1"
	a.Store.SetZoneRecordDisabled(o.ID, off)
	msg := "Record turned on."
	if off {
		msg = "Record turned off."
	}
	a.applyTo(w, r, path, msg, func() { a.Store.SetZoneRecordDisabled(o.ID, !off) }, z.Name)
}

// ---- Query tool ----

type queryData struct {
	Name, Type, Server string
	Types              []string
	Result             *resolver.QueryResult
	Err                string
	Servers            [][2]string // value, label
}

func (a *App) queryPage(w http.ResponseWriter, r *http.Request) {
	d := queryData{Name: strings.TrimSpace(r.FormValue("name")), Type: r.FormValue("type"), Server: r.FormValue("server"),
		Types: resolver.QueryTypes}
	if d.Type == "" {
		d.Type = "A"
	}
	d.Servers = [][2]string{
		{"filters", i18n.N("this server, with filters (like the devices)")},
		{"recursor", i18n.N("Recursor, without filters")},
	}
	if d.Name != "" {
		srv := a.FilterAddr
		switch {
		case d.Server == "recursor":
			srv = a.RecursorAddr
		case d.Server != "" && d.Server != "filters":
			ap, err := netip.ParseAddrPort(d.Server)
			if err != nil {
				ip, err2 := netip.ParseAddr(d.Server)
				if err2 != nil {
					d.Err = i18n.N("invalid server: enter an IP, e.g. 9.9.9.9")
					break
				}
				ap = netip.AddrPortFrom(ip, 53)
			}
			srv = ap.String()
		}
		if d.Err == "" {
			res, err := resolver.Query(srv, d.Name, d.Type)
			if err != nil {
				d.Err = err.Error()
			} else {
				d.Result = &res
			}
		}
	}
	if d.Result != nil {
		zones, _ := a.Store.Zones()
		for i, ans := range d.Result.Answers {
			if ans.Rec == nil {
				continue
			}
			best := ""
			for _, z := range zones {
				if (ans.Name == z.Name || strings.HasSuffix(ans.Name, "."+z.Name)) && len(z.Name) > len(best) {
					best = z.Name
				}
			}
			if best == "" {
				d.Result.Answers[i].Rec = nil
				continue
			}
			rec := *ans.Rec
			rec.Zone = best
			rec.Host = strings.TrimSuffix(strings.TrimSuffix(ans.Name, best), ".")
			if rec.Host == "" {
				rec.Host = "@"
			}
			d.Result.Answers[i].Rec = &rec
		}
	}
	a.renderTpl(w, r, "resolution", "query", "Query", d)
}
