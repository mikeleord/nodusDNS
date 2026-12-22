package web

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"nodusdns/internal/i18n"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"nodusdns/internal/filter"
	"nodusdns/internal/resolver"
	"nodusdns/internal/store"
)

type resolutionData struct {
	Mode       string
	Upstreams  []upRow
	ProtoNames map[string]string
	NoTLSCheck bool // Recursor too old to verify DoT certificates
	Zones      []store.CondZone
	RootCheck  *resolver.RootCheck
	DNSSEC     string
	ServeStale string
	Prefetch   string
	TLSCert    string
	TLSOK      bool
	DNSAddr    string
	DNS64      bool
	Adv        resolver.Advanced
	AdvDefault resolver.Advanced
	AdvLimits  map[string][2]int
}

func (a *App) resolutionPage(w http.ResponseWriter, r *http.Request) {
	var d resolutionData
	d.Mode = a.Resolver.Mode()
	d.Upstreams, d.ProtoNames, d.NoTLSCheck = a.upRows(), ProtoNames, !a.Resolver.TLSCheck()
	d.Zones, _ = a.Store.CondZones()
	if r.URL.Query().Get("rootcheck") == "1" {
		rc := resolver.CheckRoot()
		d.RootCheck = &rc
	}
	d.DNSSEC, d.ServeStale, d.Prefetch = recursorInfo(a.RecursorConf)
	d.TLSCert = a.TLSCert
	_, err := os.Stat(a.TLSCert)
	d.TLSOK = err == nil
	d.DNSAddr = a.DNSAddr
	d.DNS64 = a.Resolver.DNS64()
	d.Adv, d.AdvDefault, d.AdvLimits = a.Resolver.Advanced(), resolver.AdvancedDefault, resolver.AdvancedLimits
	a.render(w, r, "resolution", d)
}

// recursorInfo reads from recursor.yml the settings to show.
func recursorInfo(path string) (dnssec, stale, prefetch string) {
	dnssec, stale, prefetch = "?", "?", "?"
	b, err := os.ReadFile(path)
	if err != nil {
		return
	}
	var c struct {
		DNSSEC struct {
			Validation string `yaml:"validation"`
		} `yaml:"dnssec"`
		RecordCache struct {
			ServeStale *int `yaml:"serve_stale_extensions"`
			Refresh    *int `yaml:"refresh_on_ttl_perc"`
		} `yaml:"recordcache"`
	}
	if yaml.Unmarshal(b, &c) != nil {
		return
	}
	dnssec = map[string]string{
		"": i18n.N("validation (process)"), "off": i18n.N("off#f"), "process-no-validate": i18n.N("no validation"),
		"process": i18n.N("only when the client asks"), "log-fail": i18n.N("log errors only"),
		"validate": i18n.N("on: forged answers are rejected"),
	}[c.DNSSEC.Validation]
	stale = i18n.N("off")
	if c.RecordCache.ServeStale != nil && *c.RecordCache.ServeStale > 0 {
		stale = i18n.N("on: if the servers do not answer, uses expired answers for up to 1 hour")
	}
	prefetch = i18n.N("off")
	if c.RecordCache.Refresh != nil && *c.RecordCache.Refresh > 0 {
		prefetch = i18n.N("on: refreshes the most used domains before they expire")
	}
	return
}

// applyOrUndo applies the configuration; if it fails it undoes the change.
func (a *App) applyOrUndo(w http.ResponseWriter, r *http.Request, okMsg string, undo func(), wipe ...string) {
	a.applyTo(w, r, "/resolution", okMsg, undo, wipe...)
}

func (a *App) applyTo(w http.ResponseWriter, r *http.Request, path, okMsg string, undo func(), wipe ...string) {
	if err := a.Resolver.Apply(wipe...); err != nil {
		if undo != nil {
			undo()
			a.Resolver.Apply()
		}
		back(w, r, path, "Not saved: "+err.Error())
		return
	}
	back(w, r, path, okMsg)
}

func (a *App) resMode(w http.ResponseWriter, r *http.Request) {
	old := a.Resolver.Mode()
	if err := a.Resolver.SetMode(r.FormValue("mode")); err != nil {
		back(w, r, "/resolution", "Error: "+err.Error())
		return
	}
	a.applyOrUndo(w, r, "Mode changed.", func() { a.Resolver.SetMode(old) }, ".")
}

// upRow: a forwarder in the table.
type upRow struct {
	store.Upstream
	Protos   []string // protocols that can be chosen
	Verified bool     // the certificate is checked
}

// ProtoNames: the protocols towards the forwarders.
var ProtoNames = map[string]string{store.ProtoPlain: "unencrypted", store.ProtoDoT: "DoT", store.ProtoDoH: "DoH", store.ProtoDoQ: "DoQ"}

func (a *App) upRows() []upRow {
	ups, _ := a.Store.Upstreams()
	dot := a.Resolver.TLSCheck()
	var out []upRow
	for _, u := range ups {
		r := upRow{Upstream: u, Protos: resolver.Protos(u)}
		switch u.Proto {
		case store.ProtoDoH, store.ProtoDoQ:
			r.Verified = true
		case store.ProtoDoT:
			r.Verified = dot && u.Host != ""
		}
		out = append(out, r)
	}
	return out
}

func (a *App) upstream(id int64) (store.Upstream, bool) {
	ups, _ := a.Store.Upstreams()
	for _, u := range ups {
		if u.ID == id {
			return u, true
		}
	}
	return store.Upstream{}, false
}

// upTry tries an encrypted forwarder before using it; "" if it works.
func (a *App) upTry(r *http.Request, u store.Upstream) string {
	if err := resolver.CheckUpstream(u); err != nil {
		return "Error: " + err.Error()
	}
	if err := a.Resolver.Try(r.Context(), u); err != nil {
		return fmt.Sprintf("Error: %s does not work over %s, I won't use it: %s", u.Name, ProtoNames[u.Proto], err)
	}
	return ""
}

func (a *App) upToggle(w http.ResponseWriter, r *http.Request) {
	id, on := formID(r), r.FormValue("on") == "1"
	if u, ok := a.upstream(id); ok && on {
		if msg := a.upTry(r, u); msg != "" {
			back(w, r, "/resolution", msg)
			return
		}
	}
	a.Store.SetUpstreamEnabled(id, on)
	a.applyOrUndo(w, r, "Forwarders updated.", func() { a.Store.SetUpstreamEnabled(id, !on) })
}

func (a *App) upProto(w http.ResponseWriter, r *http.Request) {
	u, ok := a.upstream(formID(r))
	old := u.Proto
	u.Proto = r.FormValue("proto")
	if !ok || !slices.Contains(resolver.Protos(u), u.Proto) {
		back(w, r, "/resolution", "Error: protocol not available for this forwarder")
		return
	}
	msg := ""
	if u.Enabled {
		msg = a.upTry(r, u)
	} else if err := resolver.CheckUpstream(u); err != nil {
		msg = "Error: " + err.Error()
	}
	if msg != "" {
		back(w, r, "/resolution", msg)
		return
	}
	a.Store.SetUpstreamProto(u.ID, u.Proto)
	a.applyOrUndo(w, r, "Forwarders updated.", func() { a.Store.SetUpstreamProto(u.ID, old) })
}

// upAdd: a server (name or https://, tls://, quic:// address) with its IPs,
// IPs only, or lines pasted from Technitium.
func (a *App) upAdd(w http.ResponseWriter, r *http.Request) {
	fail := func(msg string) { back(w, r, "/resolution", msg) }
	name, addrs := strings.TrimSpace(r.FormValue("name")), strings.TrimSpace(r.FormValue("addrs"))
	proto := r.FormValue("proto")
	if ProtoNames[proto] == "" {
		proto = store.ProtoDoT
	}
	list, isList, err := resolver.ParseForwarderList(addrs, proto)
	if err != nil {
		fail("Error: " + err.Error())
		return
	}
	if !isList {
		host, path, port, p, err := resolver.SplitServer(r.FormValue("server"), proto)
		if err != nil {
			fail("Error: " + err.Error())
			return
		}
		if addrs == "" && host != "" {
			// the IPs are looked up by nodusDNS, with the forwarders in use now
			ctx, cancel := context.WithTimeout(r.Context(), 8*time.Second)
			defer cancel()
			ips, err := a.Resolver.LookupIPs(ctx, host)
			if err != nil || len(ips) == 0 {
				fail("Error: I can't find the server's IP addresses: enter them by hand")
				return
			}
			addrs = strings.Join(ips, " ")
		}
		if port != "" {
			f := strings.Fields(addrs)
			for i, x := range f {
				if validIP(x) {
					f[i] = net.JoinHostPort(x, port)
				}
			}
			addrs = strings.Join(f, " ")
		}
		list = []store.Upstream{{Host: host, Path: path, Proto: p, Addrs: addrs}}
	}
	for i := range list {
		u := &list[i]
		if name != "" && len(list) == 1 {
			u.Name = name
		}
		if u.Name == "" {
			u.Name = u.Host
		}
		if u.Name == "" {
			u.Name = u.Addrs
		}
		if msg := a.upTry(r, *u); msg != "" {
			fail(msg)
			return
		}
	}
	var added []string
	for _, u := range list {
		if a.Store.AddUpstream(u) == nil {
			added = append(added, u.Name)
		}
	}
	if len(added) == 0 {
		fail("Error: name already used?")
		return
	}
	a.applyOrUndo(w, r, "Forwarders added: "+strings.Join(added, ", ")+".", nil)
}

func (a *App) upDelete(w http.ResponseWriter, r *http.Request) {
	saved, ok := a.upstream(formID(r))
	a.Store.DeleteUpstream(saved.ID)
	a.applyOrUndo(w, r, "Forwarder removed.", func() {
		if ok {
			a.Store.AddUpstream(saved)
			if u, found := a.upstreamByName(saved.Name); found {
				a.Store.SetUpstreamEnabled(u.ID, saved.Enabled)
			}
		}
	})
}

func (a *App) upstreamByName(name string) (store.Upstream, bool) {
	ups, _ := a.Store.Upstreams()
	for _, u := range ups {
		if u.Name == name {
			return u, true
		}
	}
	return store.Upstream{}, false
}

func (a *App) zoneAdd(w http.ResponseWriter, r *http.Request) {
	zone, ok := filter.NormDomain(r.FormValue("zone"))
	if !ok {
		// single-label zones allowed too (e.g. "lan", "int")
		z := strings.ToLower(strings.Trim(strings.TrimSpace(r.FormValue("zone")), "."))
		if _, ok2 := filter.NormDomain(z + ".x"); !ok2 || strings.Contains(z, ".") {
			back(w, r, "/resolution", "Invalid domain")
			return
		}
		zone = z
	}
	servers := strings.TrimSpace(r.FormValue("servers"))
	if _, err := resolver.ParseAddrs(servers, store.ProtoPlain); err != nil {
		back(w, r, "/resolution", "Error: "+err.Error())
		return
	}
	a.Store.AddCondZone(zone, servers, r.FormValue("nodnssec") == "1")
	a.applyOrUndo(w, r, fmt.Sprintf("Forwarding for %s saved.", zone), func() { a.Store.DeleteCondZone(zone) }, zone)
}

func (a *App) zoneDelete(w http.ResponseWriter, r *http.Request) {
	zone := r.FormValue("zone")
	a.Store.DeleteCondZone(zone)
	a.applyOrUndo(w, r, "Forwarding removed.", nil, zone)
}

func (a *App) recAdd(w http.ResponseWriter, r *http.Request) {
	n, t, v, err := resolver.CheckRecord(r.FormValue("name"), r.FormValue("type"), r.FormValue("value"))
	if err != nil {
		back(w, r, zonesPath, "Error: "+err.Error())
		return
	}
	ext, err := resolver.CheckExt(t, r.FormValue("ext"), r.FormValue("extip"))
	if err != nil {
		back(w, r, zonesPath, "Error: "+err.Error())
		return
	}
	a.Store.AddLocalRecord(n, t, v, ext)
	a.applyTo(w, r, zonesPath, "Name saved (active within 30 seconds).", nil)
}

func (a *App) recDelete(w http.ResponseWriter, r *http.Request) {
	a.Store.DeleteLocalRecord(formID(r))
	a.applyTo(w, r, zonesPath, "Name removed.", nil)
}

func (a *App) resDNS64(w http.ResponseWriter, r *http.Request) {
	on := r.FormValue("on") == "1"
	a.Resolver.SetDNS64(on)
	a.applyOrUndo(w, r, "DNS64 updated: the Recursor is restarting (a few seconds).", func() { a.Resolver.SetDNS64(!on) })
}

// resCache empties the Recursor cache: all of it, or a domain with its subdomains.
func (a *App) resCache(w http.ResponseWriter, r *http.Request) {
	name := "."
	if d := strings.TrimSpace(r.FormValue("domain")); d != "" {
		n, ok := filter.NormDomain(d)
		if !ok {
			z := strings.ToLower(strings.Trim(d, "."))
			if _, ok2 := filter.NormDomain(z + ".x"); !ok2 || strings.Contains(z, ".") {
				back(w, r, "/resolution", "Invalid domain")
				return
			}
			n = z
		}
		name = n
	}
	if err := a.Resolver.WipeCache(name); err != nil {
		back(w, r, "/resolution", "Error: "+err.Error())
		return
	}
	if name == "." {
		back(w, r, "/resolution", "Cache cleared.")
		return
	}
	back(w, r, "/resolution", fmt.Sprintf("%s removed from the cache, with its subdomains.", name))
}

// resAdvanced saves the expert options of the Recursor (it restarts it).
func (a *App) resAdvanced(w http.ResponseWriter, r *http.Request) {
	old := a.Resolver.Advanced()
	n := func(k string) int {
		v, err := strconv.Atoi(strings.TrimSpace(r.FormValue(k)))
		if err != nil {
			return -1
		}
		return v
	}
	adv := resolver.Advanced{QNameMin: r.FormValue("qname_min") == "1", Timeout: n("timeout"),
		MaxQPerQ: n("max_qperq"), MaxDepth: n("max_depth"), MaxTotal: n("max_total")}
	if r.FormValue("reset") == "1" {
		adv = resolver.AdvancedDefault
	}
	if adv == old {
		back(w, r, "/resolution", "No changes.")
		return
	}
	if err := a.Resolver.SetAdvanced(adv); err != nil {
		back(w, r, "/resolution", "Error: "+err.Error())
		return
	}
	a.applyOrUndo(w, r, "Advanced options saved: the Recursor is restarting (a few seconds).", func() { a.Resolver.SetAdvanced(old) })
}
