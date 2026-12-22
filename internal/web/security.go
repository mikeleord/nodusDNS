package web

// Settings › Security: DDNS names, automatic blocking of abusers, CrowdSec.

import (
	"fmt"
	"log"
	"net/http"
	"net/netip"
	"strconv"
	"strings"

	"nodusdns/internal/crowdsec"
	"nodusdns/internal/filter"
	"nodusdns/internal/i18n"
	"nodusdns/internal/store"
)

func (a *App) abuseToggle(w http.ResponseWriter, r *http.Request) {
	on := r.FormValue("on") == "1"
	if err := a.Filter.SetAbuseOn(on); err != nil {
		back(w, r, secPath, "Error: "+err.Error())
		return
	}
	msg := i18n.N("Automatic blocking off: anyone blocked is free again (within 5 seconds).")
	if on {
		msg = i18n.N("Automatic blocking on (within 5 seconds).")
	}
	back(w, r, secPath, msg)
}

func (a *App) abuseSave(w http.ResponseWriter, r *http.Request) {
	old := a.Filter.Abuse()
	s := filter.Abuse{Own: r.FormValue("own") == "1", IDs: r.FormValue("ids") == "1", Repeat: old.Repeat, LongHours: old.LongHours}
	// long block: optional fields, empty = as before
	for k, p := range map[string]*int{"repeat": &s.Repeat, "long": &s.LongHours} {
		if v := strings.TrimSpace(r.FormValue(k)); v != "" {
			n, err := strconv.Atoi(v)
			if err != nil {
				back(w, r, secPath, "Error: type a number in every box")
				return
			}
			*p = n
		}
	}
	for k, p := range map[string]*int{"qps": &s.QPS, "nx": &s.NX, "servfail": &s.ServFail, "minutes": &s.Minutes,
		"id_qps": &s.IDQPS, "id_nx": &s.IDNX, "id_servfail": &s.IDServFail} {
		n, err := strconv.Atoi(strings.TrimSpace(r.FormValue(k)))
		if err != nil {
			back(w, r, secPath, "Error: type a number in every box")
			return
		}
		*p = n
	}
	if err := a.Filter.SetAbuse(s, r.FormValue("never")); err != nil {
		back(w, r, secPath, "Error: "+err.Error())
		return
	}
	back(w, r, secPath, "Saved (active within 5 seconds).")
}

func (a *App) abuseFree(w http.ResponseWriter, r *http.Request) {
	if err := a.Filter.Unblock(r.FormValue("net")); err != nil {
		back(w, r, secPath, "Error: "+err.Error())
		return
	}
	back(w, r, secPath, "Unblocked (within 2 seconds). If it continues, it will be blocked again.")
}

// ---- DDNS names ----

func (a *App) ddnsAdd(w http.ResponseWriter, r *http.Request) {
	label, _ := strconv.ParseInt(r.FormValue("label"), 10, 64)
	d, failed, err := a.Filter.AddDDNS(r.Context(), r.FormValue("name"), label)
	switch {
	case err != nil:
		back(w, r, secPath, "Error: "+err.Error())
	case failed != "":
		back(w, r, secPath, fmt.Sprintf("Saved, but %s has no usable address for now: I will keep trying.", d.Name))
	default:
		back(w, r, secPath, fmt.Sprintf("Added: %s can use the DNS (within 5 seconds).", d.Name))
	}
}

func (a *App) ddnsDelete(w http.ResponseWriter, r *http.Request) {
	if err := a.Filter.DeleteDDNS(r.FormValue("name")); err != nil {
		back(w, r, secPath, "Error: "+err.Error())
		return
	}
	back(w, r, secPath, "Name removed: its address is no longer allowed (within 5 seconds).")
}

func (a *App) ddnsEvery(w http.ResponseWriter, r *http.Request) {
	n, _ := strconv.Atoi(r.FormValue("minutes"))
	if err := a.Filter.SetDDNSMinutes(n); err != nil {
		back(w, r, secPath, "Error: "+err.Error())
		return
	}
	back(w, r, secPath, "Saved.")
}

// ---- CrowdSec ----

func (a *App) crowdsecToggle(w http.ResponseWriter, r *http.Request) {
	on := r.FormValue("on") == "1"
	err := a.CrowdSec.SetOn(r.Context(), on)
	if werr := a.Filter.WriteACL(); err == nil {
		err = werr // abuse.txt tells dnsdist who does the second level
	}
	switch {
	case err != nil:
		back(w, r, secPath, "Error: "+err.Error())
	case !on:
		back(w, r, secPath, "CrowdSec turned off.")
	case !a.CrowdSec.Status().Key:
		back(w, r, secPath, "Now enter the CrowdSec key.")
	default:
		back(w, r, secPath, "CrowdSec turned on.")
	}
}

func (a *App) crowdsecSave(w http.ResponseWriter, r *http.Request) {
	if err := a.CrowdSec.Save(r.Context(), r.FormValue("url"), r.FormValue("key")); err != nil {
		back(w, r, secPath, "Error: "+err.Error())
		return
	}
	back(w, r, secPath, fmt.Sprintf("Connected to CrowdSec: %d addresses in the list.", a.CrowdSec.Status().Count))
}

// alsoBanned: the rows of "Blocked now" that CrowdSec bans too, with the
// address or network of the ban. Their Unblock does not remove the ban: the
// page says so. The key is the Net of a DNS row or the Addr of a login row.
func alsoBanned(bans []netip.Prefix, blocked []filter.BlockedNet, logins []loginBlock) map[string]string {
	out := map[string]string{}
	add := func(key string, p netip.Prefix) {
		for _, b := range bans {
			if b.Overlaps(p) {
				out[key] = crowdsec.Ban{Net: b.String()}.Name()
				return
			}
		}
	}
	for _, b := range blocked {
		if p, err := netip.ParsePrefix(b.Net); err == nil {
			add(b.Net, p)
		}
	}
	for _, l := range logins {
		if ip, err := netip.ParseAddr(l.Addr); err == nil {
			ip = ip.Unmap().WithZone("")
			add(l.Addr, netip.PrefixFrom(ip, ip.BitLen()))
		}
	}
	return out
}

// csPath: the CrowdSec section of the Security page.
const csPath = secPath + "#crowdsec"

// crowdsecMachine saves (or removes) the "machine" credential used by Unblock.
// The password never comes back to the page.
func (a *App) crowdsecMachine(w http.ResponseWriter, r *http.Request) {
	login, pass := r.FormValue("machine"), r.FormValue("password")
	if r.FormValue("remove") == "1" {
		login, pass = "", ""
	}
	if err := a.CrowdSec.SaveMachine(r.Context(), login, pass); err != nil {
		back(w, r, csPath, "Error: "+err.Error())
		return
	}
	if login == "" {
		back(w, r, csPath, "Machine credential removed: Unblock is no longer available.")
		return
	}
	back(w, r, csPath, "Machine credential saved: Unblock now removes CrowdSec bans.")
}

// crowdsecUnban removes a CrowdSec ban. Only an administrator with
// two-step verification on: whoever got in with the password alone
// cannot free anyone. The log line has only the address (privacy).
func (a *App) crowdsecUnban(w http.ResponseWriter, r *http.Request) {
	if u, _ := userFrom(r); u.Role != store.RoleAdmin || u.TOTP == "" {
		back(w, r, csPath, "Error: unblocking in CrowdSec requires an administrator with two-step verification turned on.")
		return
	}
	ip, n, err := a.CrowdSec.Unban(r.Context(), r.FormValue("ip"))
	if err != nil {
		back(w, r, csPath, "Error: "+err.Error())
		return
	}
	log.Printf("nodusdns: crowdsec unblocked ip=%s from the panel", ip)
	if n == 1 {
		back(w, r, csPath, "Unblocked in CrowdSec: 1 ban removed. The firewall lets it through within a few seconds.")
		return
	}
	back(w, r, csPath, fmt.Sprintf("Unblocked in CrowdSec: %d bans removed. The firewall lets it through within a few seconds.", n))
}
