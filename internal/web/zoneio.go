package web

// Resolution › Local zones: import and export (BIND, hosts, CSV).

import (
	"fmt"
	"io"
	"log"
	"net/http"
	"strings"
	"time"

	"nodusdns/internal/i18n"
	"nodusdns/internal/resolver"
	"nodusdns/internal/store"
)

const maxZoneFile = 2 << 20

// zoneExport: ?zone=home&f=bind|hosts|csv; without zone, a CSV with all the
// zones and the single names.
func (a *App) zoneExport(w http.ResponseWriter, r *http.Request) {
	name, f := r.FormValue("zone"), r.FormValue("f")
	var z store.Zone
	if name != "" {
		var ok bool
		if z, ok = a.Store.Zone(name); !ok {
			http.NotFound(w, r)
			return
		}
	} else {
		f = resolver.FmtCSV
	}
	recs, err := a.Store.ZoneRecords(name)
	if err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	file := "nodusdns-zone-" + time.Now().Format("20060102")
	if name != "" {
		file = name
	}
	send := func(ctype, ext string) {
		w.Header().Set("Content-Type", ctype+"; charset=utf-8")
		w.Header().Set("Content-Disposition", `attachment; filename="`+file+ext+`"`)
	}
	switch f {
	case resolver.FmtHosts:
		send("text/plain", ".hosts")
		io.WriteString(w, resolver.ExportHosts(z, recs))
	case resolver.FmtCSV:
		var singles []store.LocalRecord
		if name == "" {
			singles, _ = a.Store.LocalRecords()
		}
		send("text/csv", ".csv")
		if err := resolver.ExportCSV(w, recs, singles); err != nil {
			log.Printf("zone export: %v", err)
		}
	default:
		send("text/plain", ".zone")
		io.WriteString(w, resolver.ExportBIND(z, recs, a.DNSAddr))
	}
}

func (a *App) zoneImport(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, maxZoneFile)
	file, _, err := r.FormFile("file")
	if err != nil {
		back(w, r, zonesPath, "Error: choose a zone file (2 MB at most)")
		return
	}
	defer file.Close()
	b, err := io.ReadAll(file)
	if err != nil {
		back(w, r, zonesPath, "Error: "+err.Error())
		return
	}
	var known []string
	zs, _ := a.Store.Zones()
	for _, z := range zs {
		known = append(known, z.Name)
	}
	im, err := resolver.ParseZoneFile(string(b), r.FormValue("format"), strings.TrimSpace(r.FormValue("zone")), known)
	if err != nil {
		back(w, r, zonesPath, "Error: "+err.Error())
		return
	}
	conds, _ := a.Store.CondZones()
	for _, z := range im.Zones {
		for _, c := range conds {
			if c.Zone == z.Name {
				back(w, r, zonesPath, fmt.Sprintf("Error: %s is already a conditional forwarder", z.Name))
				return
			}
		}
	}

	replace := r.FormValue("replace") == "1"
	skipped := im.Skipped
	var undo []func()
	undoAll := func() {
		for i := len(undo) - 1; i >= 0; i-- {
			undo[i]()
		}
	}
	added, dup := 0, 0
	var wipe []string
	for _, z := range im.Zones {
		old, exists := a.Store.Zone(z.Name)
		have, _ := a.Store.ZoneRecords(z.Name)
		keep := have
		if replace {
			keep = nil
		}
		recs, d, bad := resolver.CheckImport(z.Records, keep)
		dup += d
		skipped = append(skipped, bad...)
		if len(recs) == 0 {
			continue // nothing good: the zone stays as it is
		}
		ttl := z.TTL
		if ttl == 0 {
			ttl = 300
			if exists {
				ttl = old.TTL
			}
		}
		if err := a.Store.ImportZone(z.Name, ttl, recs, replace); err != nil {
			undoAll()
			back(w, r, zonesPath, "Error: "+err.Error())
			return
		}
		undo = append(undo, func() {
			if exists {
				a.Store.ImportZone(z.Name, old.TTL, have, true)
			} else {
				a.Store.DeleteZone(z.Name)
			}
		})
		added += len(recs)
		wipe = append(wipe, z.Name)
	}
	singles, _ := a.Store.LocalRecords()
	had := map[[3]string]bool{}
	for _, s := range singles {
		had[[3]string{s.Name, s.Type, s.Value}] = true
	}
	var mine [][3]string // single names added now
	for _, s := range im.Singles {
		n, t, v, err := resolver.CheckRecord(s.Name, s.Type, s.Value)
		if err != nil {
			skipped = append(skipped, fmt.Sprintf("%s: %v", s.Name, err))
			continue
		}
		k := [3]string{n, t, v}
		if had[k] {
			dup++
			continue
		}
		if err := a.Store.AddLocalRecord(n, t, v, s.Ext); err != nil {
			skipped = append(skipped, fmt.Sprintf("%s: %v", n, err))
			continue
		}
		had[k] = true
		mine = append(mine, k)
		added++
	}
	undo = append(undo, func() {
		now, _ := a.Store.LocalRecords()
		for _, s := range now {
			for _, k := range mine {
				if k == [3]string{s.Name, s.Type, s.Value} {
					a.Store.DeleteLocalRecord(s.ID)
				}
			}
		}
	})

	why := strings.Join(skipped[:min(len(skipped), 5)], "; ")
	if len(skipped) > 5 {
		why += "…"
	}
	lang := reqLang(r)
	switch {
	case added == 0 && dup == 0 && len(skipped) > 0:
		back(w, r, zonesPath, i18n.T(lang, i18n.N("Error: no records imported. Skipped: %s"), why))
	case added == 0 && len(skipped) == 0:
		back(w, r, zonesPath, "No new records: they were all there already.")
	case len(skipped) > 0:
		a.applyTo(w, r, zonesPath, i18n.T(lang, i18n.N("Records imported: %d, already present: %d, skipped %d: %s"), added, dup, len(skipped), why), undoAll, wipe...)
	default:
		a.applyTo(w, r, zonesPath, i18n.T(lang, i18n.N("Records imported: %d, already present: %d."), added, dup), undoAll, wipe...)
	}
}
