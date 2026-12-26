package web

// Devices: list with own ID, profiles with schedules, network labels.

import (
	"context"
	"fmt"
	"log"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"nodusdns/internal/devices"
	"nodusdns/internal/filter"
	"nodusdns/internal/i18n"
	"nodusdns/internal/stats"
	"nodusdns/internal/store"
)

const (
	devPath  = "/devices"
	profPath = "/devices/profiles"
)

func (a *App) deviceRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET "+devPath, a.devListPage)
	mux.HandleFunc("POST "+devPath+"/add", a.devAdd)
	mux.HandleFunc("GET "+devPath+"/d/{id}", a.devPage)
	mux.HandleFunc("POST "+devPath+"/d/{id}", a.devSave)
	mux.HandleFunc("POST "+devPath+"/d/{id}/toggle", a.devToggle)
	mux.HandleFunc("POST "+devPath+"/d/{id}/new-id", a.devNewIdent)
	mux.HandleFunc("POST "+devPath+"/d/{id}/delete", a.devDelete)
	mux.HandleFunc("GET "+profPath, a.profListPage)
	mux.HandleFunc("POST "+profPath+"/add", a.profAdd)
	mux.HandleFunc("POST "+profPath+"/timezone", a.profTZ)
	mux.HandleFunc("GET "+profPath+"/{id}", a.profPage)
	mux.HandleFunc("POST "+profPath+"/{id}", a.profSave)
	mux.HandleFunc("POST "+profPath+"/{id}/slot", a.slotAdd)
	mux.HandleFunc("POST "+profPath+"/{id}/slot/delete", a.slotDelete)
	mux.HandleFunc("POST "+profPath+"/{id}/delete", a.profDelete)
	mux.HandleFunc("POST /settings/labels", a.labelSave)
	mux.HandleFunc("POST /settings/labels/delete", a.labelDelete)
	mux.HandleFunc("POST /settings/client", a.clientsSave)
}

func pathID(r *http.Request) int64 {
	id, _ := strconv.ParseInt(r.PathValue("id"), 10, 64)
	return id
}

// ---- list ----

type devRow struct {
	store.Device
	LabelName, ProfileName string
	Seen                   time.Time
	From                   netip.Addr // where the last query came from
}

type devListData struct {
	Devices  []devRow
	Labels   []store.Label
	Profiles []store.Profile
	Crypt    string
	Detected []devices.Detected
	ListOn   bool
}

func (a *App) devListPage(w http.ResponseWriter, r *http.Request) {
	d := devListData{Crypt: a.Filter.Crypt()}
	d.ListOn, d.Detected = a.Devices.ListOn(), a.detected(r.Context())
	d.Labels, _ = a.Store.Labels()
	d.Profiles, _ = a.Store.Profiles()
	devs, _ := a.Store.Devices()
	for _, x := range devs {
		row := devRow{Device: x}
		row.Seen, row.From = a.Devices.Clients.LastSeen(x.ID)
		for _, l := range d.Labels {
			if l.ID == x.Label {
				row.LabelName = l.Name
			}
		}
		for _, p := range d.Profiles {
			if p.ID == x.Profile {
				row.ProfileName = p.Name
			}
		}
		d.Devices = append(d.Devices, row)
	}
	a.renderTpl(w, r, "devices", "devicelist", "Devices", d)
}

// detected: the clients not yet in Devices, with the reverse name if any.
func (a *App) detected(ctx context.Context) []devices.Detected {
	list := a.Devices.Clients.Detected(time.Now(), 100)
	ctx, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()
	var wg sync.WaitGroup
	for i := range list {
		wg.Go(func() { list[i].Name = a.Resolver.LookupName(ctx, list[i].IP) })
	}
	wg.Wait()
	return list
}

// devForm reads and checks the common fields of a device.
func (a *App) devForm(r *http.Request, d *store.Device) error {
	d.Name = strings.TrimSpace(r.FormValue("name"))
	if d.Name == "" || len(d.Name) > 64 {
		return fmt.Errorf("enter a name (at most 64 characters)")
	}
	d.Label, _ = strconv.ParseInt(r.FormValue("label"), 10, 64)
	d.Profile, _ = strconv.ParseInt(r.FormValue("profile"), 10, 64)
	labels, err := a.Store.Labels()
	if err != nil {
		return err
	}
	if d.Label != 0 && !slices.ContainsFunc(labels, func(l store.Label) bool { return l.ID == d.Label }) {
		return fmt.Errorf("label not found")
	}
	if _, ok := a.Store.Profile(d.Profile); d.Profile != 0 && !ok {
		return fmt.Errorf("profile not found")
	}
	macs, err := devices.ParseMACs(r.FormValue("mac"))
	if err != nil {
		return err
	}
	devs, _ := a.Store.Devices()
	for _, o := range devs {
		for _, x := range strings.Fields(o.MAC) {
			if o.ID != d.ID && slices.Contains(macs, x) {
				return fmt.Errorf("%s already belongs to %s", x, o.Name)
			}
		}
	}
	d.MAC = strings.Join(macs, " ")
	d.Nets = ""
	if t := strings.TrimSpace(r.FormValue("nets")); t != "" {
		nets, _, err := filter.ParseACL(t)
		if err != nil {
			return err
		}
		for _, o := range devs {
			for _, n := range strings.Fields(o.Nets) {
				if o.ID != d.ID && slices.Contains(nets, n) {
					return fmt.Errorf("%s already belongs to %s", n, o.Name)
				}
			}
		}
		d.Nets = strings.Join(nets, " ")
	}
	return nil
}

func (a *App) saveDevice(d store.Device) (int64, error) {
	id, err := a.Store.SaveDevice(d)
	if err != nil {
		if strings.Contains(err.Error(), "UNIQUE") {
			err = fmt.Errorf("a device with this name already exists")
		}
		return 0, err
	}
	if d.ID == 0 {
		// the number may be the one of a deleted device, whose last queries
		// arrived after the deletion
		if err := a.Devices.Clients.ForgetDevice(id); err != nil {
			log.Printf("devices: %v", err)
		}
	}
	return id, a.Devices.Changed()
}

func (a *App) devAdd(w http.ResponseWriter, r *http.Request) {
	d := store.Device{Enabled: true}
	if err := a.devForm(r, &d); err != nil {
		back(w, r, devPath, "Error: "+err.Error())
		return
	}
	d.Ident = devices.NewIdent(d.Name)
	if _, err := a.saveDevice(d); err != nil {
		back(w, r, devPath, "Error: "+err.Error())
		return
	}
	back(w, r, devPath, "Device added: open it to copy its addresses.")
}

// ---- a device ----

type devData struct {
	Device   store.Device
	Labels   []store.Label
	Profiles []store.Profile
	Seen     time.Time
	From     netip.Addr
	Detected []devices.Detected
	Crypt    string
	Host     string
	DoH      string
	Name     string // DoT/DoQ name, "" if the server has only an IP
	DoQ      string
	DoTPort  int
	On       map[string]bool
	NameOK   bool   // the certificate covers the name (wildcard)
	ServerIP string // for the MikroTik static record
	Proxied  bool   // reverse proxy in front: the record may need its address
}

func (a *App) deviceOr404(w http.ResponseWriter, r *http.Request) (store.Device, bool) {
	d, ok := a.Store.Device(pathID(r))
	if !ok {
		http.NotFound(w, r)
	}
	return d, ok
}

func devURL(id int64) string { return devPath + "/d/" + strconv.FormatInt(id, 10) }

func (a *App) devPage(w http.ResponseWriter, r *http.Request) {
	dev, ok := a.deviceOr404(w, r)
	if !ok {
		return
	}
	info := a.deviceInfo()
	d := devData{Device: dev, Detected: a.detected(r.Context()), Crypt: a.Filter.Crypt(), Host: info.Host,
		On: info.On, DoTPort: info.DoTPort, DoH: info.DoH + "/" + dev.Ident, ServerIP: info.IP, Proxied: info.Proxied}
	d.Seen, d.From = a.Devices.Clients.LastSeen(dev.ID)
	if info.Public != "" && validIP(info.Public) {
		d.ServerIP = info.Public
	}
	if info.ServerName != "" {
		d.Name = dev.Ident + "." + info.ServerName
		d.DoQ = strings.Replace(info.DoQ, "quic://", "quic://"+dev.Ident+".", 1)
		d.NameOK = info.Cert.OK && info.Cert.covers(d.Name)
	}
	d.Labels, _ = a.Store.Labels()
	d.Profiles, _ = a.Store.Profiles()
	a.renderTpl(w, r, "devices", "device", dev.Name, d)
}

func (a *App) devSave(w http.ResponseWriter, r *http.Request) {
	d, ok := a.deviceOr404(w, r)
	if !ok {
		return
	}
	if err := a.devForm(r, &d); err != nil {
		back(w, r, devURL(d.ID), "Error: "+err.Error())
		return
	}
	if _, err := a.saveDevice(d); err != nil {
		back(w, r, devURL(d.ID), "Error: "+err.Error())
		return
	}
	back(w, r, devURL(d.ID), "Saved (active within 5 seconds).")
}

func (a *App) devToggle(w http.ResponseWriter, r *http.Request) {
	d, ok := a.deviceOr404(w, r)
	if !ok {
		return
	}
	d.Enabled = r.FormValue("on") == "1"
	if _, err := a.saveDevice(d); err != nil {
		back(w, r, devPath, "Error: "+err.Error())
		return
	}
	msg := i18n.N("Device turned back on (within 5 seconds).")
	if !d.Enabled {
		msg = i18n.N("Device turned off: its ID is no longer valid (within 5 seconds).")
	}
	back(w, r, devPath, msg)
}

func (a *App) devNewIdent(w http.ResponseWriter, r *http.Request) {
	d, ok := a.deviceOr404(w, r)
	if !ok {
		return
	}
	d.Ident = devices.NewIdent(d.Name)
	if _, err := a.saveDevice(d); err != nil {
		back(w, r, devURL(d.ID), "Error: "+err.Error())
		return
	}
	back(w, r, devURL(d.ID), "ID changed: the old one is no longer valid, update the device.")
}

func (a *App) devDelete(w http.ResponseWriter, r *http.Request) {
	if err := a.Store.DeleteDevice(pathID(r)); err != nil {
		back(w, r, devPath, "Error: "+err.Error())
		return
	}
	a.Devices.Changed()
	if err := a.Devices.Clients.ForgetDevice(pathID(r)); err != nil {
		log.Printf("devices: %v", err)
	}
	a.watchReload()
	http.Redirect(w, r, devPath, http.StatusSeeOther)
}

// ---- profiles ----

type profRow struct {
	store.Profile
	State int // now: 0 nothing, 1 scheduled services, 2 everything blocked
}

type profListData struct {
	Profiles []profRow
	TZ       string
	Now      time.Time
}

func (a *App) profListPage(w http.ResponseWriter, r *http.Request) {
	d := profListData{TZ: a.Store.Setting("profile_tz", ""), Now: time.Now().In(a.Devices.Location())}
	ps, _ := a.Store.Profiles()
	for _, p := range ps {
		d.Profiles = append(d.Profiles, profRow{p, devices.TimeState(p.Rules, d.Now)})
	}
	a.renderTpl(w, r, "devices", "profiles", "Profiles", d)
}

func profName(r *http.Request) (string, bool) {
	n := strings.TrimSpace(r.FormValue("name"))
	return n, n != "" && len(n) <= 64
}

func (a *App) profAdd(w http.ResponseWriter, r *http.Request) {
	n, ok := profName(r)
	if !ok {
		back(w, r, profPath, "Error: enter a name (at most 64 characters)")
		return
	}
	if _, err := a.Store.SaveProfile(store.Profile{Name: n}); err != nil {
		back(w, r, profPath, "Error: a profile with this name already exists")
		return
	}
	a.Devices.Apply()
	back(w, r, profPath, "Profile created: open it to choose rules and schedule.")
}

func (a *App) profTZ(w http.ResponseWriter, r *http.Request) {
	tz := strings.TrimSpace(r.FormValue("tz"))
	if tz != "" {
		if _, err := time.LoadLocation(tz); err != nil || tz == "Local" {
			back(w, r, profPath, "Error: invalid time zone, e.g. Europe/Rome")
			return
		}
	}
	if err := a.Store.SetSetting("profile_tz", tz); err != nil {
		back(w, r, profPath, "Error: "+err.Error())
		return
	}
	a.Devices.Apply()
	back(w, r, profPath, "Saved.")
}

type profSvc struct {
	svcItem
	When string // "" (inherited), always, schedule, allowed
}

type profGroup struct {
	Name     string
	On       int // blocked by the profile
	Permit   int // allowed by the profile
	Services []profSvc
}

type profData struct {
	Profile store.Profile
	Groups  []profGroup
	Days    []string
	Slots   []slotRow
	State   int
	Paused  int // minutes to the end of the pause
	Now     time.Time
	Block   string
	Allow   string
}

type slotRow struct {
	Days     string
	From, To string
	NextDay  bool
	All      bool
	Active   bool
}

var dayNames = []string{i18n.N("Mon"), i18n.N("Tue"), i18n.N("Wed"), i18n.N("Thu"), i18n.N("Fri"), i18n.N("Sat"), i18n.N("Sun")}

func clock(m int) string { return fmt.Sprintf("%02d:%02d", m/60, m%60) }

func (a *App) profPage(w http.ResponseWriter, r *http.Request) {
	p, ok := a.Store.Profile(pathID(r))
	if !ok {
		http.NotFound(w, r)
		return
	}
	now := time.Now().In(a.Devices.Location())
	d := profData{Profile: p, Days: dayNames, State: devices.TimeState(p.Rules, now), Now: now,
		Block: strings.Join(p.Rules.Block, "\n"), Allow: strings.Join(p.Rules.Allow, "\n")}
	// On = blocked now on the whole network: it is what is inherited
	network, _ := a.Store.EnabledServices()
	for _, g := range a.serviceGroups(network) {
		pg := profGroup{Name: g.Name}
		for _, s := range g.Services {
			x := profSvc{svcItem: s}
			switch {
			case slices.Contains(p.Rules.Services, s.ID):
				x.When = "always"
			case slices.Contains(p.Rules.Timed, s.ID):
				x.When = "scheduled"
			case slices.Contains(p.Rules.Permit, s.ID):
				x.When = "allowed"
			}
			switch x.When {
			case "always", "scheduled":
				pg.On++
			case "allowed":
				pg.Permit++
			}
			pg.Services = append(pg.Services, x)
		}
		d.Groups = append(d.Groups, pg)
	}
	lang := reqLang(r)
	for _, s := range p.Rules.Slots {
		row := slotRow{From: clock(s.From), To: clock(s.To), NextDay: s.To <= s.From, All: s.All, Active: devices.Active(s, now)}
		var days []string
		for i, on := range s.Days {
			if on {
				days = append(days, i18n.T(lang, dayNames[i]))
			}
		}
		row.Days = strings.Join(days, " ")
		if len(days) == 7 {
			row.Days = i18n.T(lang, i18n.N("every day#alt"))
		}
		d.Slots = append(d.Slots, row)
	}
	d.Paused = minutesLeft(a.Devices.PausedUntil(p.ID))
	a.renderTpl(w, r, "devices", "profile", p.Name, d)
}

func profURL(id int64) string { return profPath + "/" + strconv.FormatInt(id, 10) }

// domainList: valid domains of the text and the rejected ones.
func domainList(text string) (ok, bad []string) {
	for _, f := range strings.FieldsFunc(text, func(c rune) bool {
		return c == ',' || c == ' ' || c == '\n' || c == '\r' || c == '\t'
	}) {
		if d, valid := filter.NormDomain(f); valid {
			ok = append(ok, d)
		} else {
			bad = append(bad, f)
		}
	}
	slices.Sort(ok)
	return slices.Compact(ok), bad
}

func (a *App) profSave(w http.ResponseWriter, r *http.Request) {
	p, ok := a.Store.Profile(pathID(r))
	if !ok {
		http.NotFound(w, r)
		return
	}
	path := profURL(p.ID)
	if p.Name, ok = profName(r); !ok {
		back(w, r, path, "Error: enter a name (at most 64 characters)")
		return
	}
	p.Rules.NoNetwork = r.FormValue("network") != "1"
	p.Rules.Safe = r.FormValue("safe") == "1"
	var bad1, bad2 []string
	p.Rules.Block, bad1 = domainList(r.FormValue("block"))
	p.Rules.Allow, bad2 = domainList(r.FormValue("allow"))
	// without the catalogue the form has no services: the previous ones stay
	if r.FormValue("services") == "1" {
		p.Rules.Services, p.Rules.Timed, p.Rules.Permit = nil, nil, nil
		for k, v := range r.PostForm {
			if id, ok := strings.CutPrefix(k, "svc:"); ok && len(v) > 0 {
				switch v[0] {
				case "always":
					p.Rules.Services = append(p.Rules.Services, id)
				case "scheduled":
					p.Rules.Timed = append(p.Rules.Timed, id)
				case "allowed":
					p.Rules.Permit = append(p.Rules.Permit, id)
				}
			}
		}
		slices.Sort(p.Rules.Services)
		slices.Sort(p.Rules.Timed)
		slices.Sort(p.Rules.Permit)
	}
	if _, err := a.Store.SaveProfile(p); err != nil {
		back(w, r, path, "Error: a profile with this name already exists")
		return
	}
	if err := a.Devices.Apply(); err != nil {
		back(w, r, path, "Error: "+err.Error())
		return
	}
	if bad := append(bad1, bad2...); len(bad) > 0 {
		back(w, r, path, "Saved, but discarded because invalid: "+strings.Join(bad, ", "))
		return
	}
	back(w, r, path, "Saved (active within 15 seconds).")
}

func parseClock(s string) (int, bool) {
	t, err := time.Parse("15:04", strings.TrimSpace(s))
	return t.Hour()*60 + t.Minute(), err == nil
}

func (a *App) slotAdd(w http.ResponseWriter, r *http.Request) {
	p, ok := a.Store.Profile(pathID(r))
	if !ok {
		http.NotFound(w, r)
		return
	}
	path := profURL(p.ID)
	var s store.Slot
	r.ParseForm()
	any := false
	for _, v := range r.Form["day"] {
		if i, err := strconv.Atoi(v); err == nil && i >= 0 && i < 7 {
			s.Days[i], any = true, true
		}
	}
	var ok1, ok2 bool
	s.From, ok1 = parseClock(r.FormValue("from"))
	s.To, ok2 = parseClock(r.FormValue("to"))
	s.All = r.FormValue("what") == "all"
	switch {
	case !any:
		back(w, r, path, "Error: choose at least one day")
		return
	case !ok1 || !ok2:
		back(w, r, path, "Error: invalid time, e.g. 21:30")
		return
	case len(p.Rules.Slots) >= 50:
		back(w, r, path, "Error: too many time slots (50 at most)")
		return
	}
	p.Rules.Slots = append(p.Rules.Slots, s)
	if _, err := a.Store.SaveProfile(p); err != nil {
		back(w, r, path, "Error: "+err.Error())
		return
	}
	a.Devices.Apply()
	back(w, r, path, "Time slot added.")
}

func (a *App) slotDelete(w http.ResponseWriter, r *http.Request) {
	p, ok := a.Store.Profile(pathID(r))
	i, err := strconv.Atoi(r.FormValue("i"))
	if !ok || err != nil || i < 0 || i >= len(p.Rules.Slots) {
		back(w, r, profPath, "Error: time slot not found")
		return
	}
	p.Rules.Slots = slices.Delete(p.Rules.Slots, i, i+1)
	if _, err := a.Store.SaveProfile(p); err != nil {
		back(w, r, profURL(p.ID), "Error: "+err.Error())
		return
	}
	a.Devices.Apply()
	back(w, r, profURL(p.ID), "Time slot removed.")
}

func (a *App) profDelete(w http.ResponseWriter, r *http.Request) {
	if err := a.Store.DeleteProfile(pathID(r)); err != nil {
		back(w, r, profPath, "Error: "+err.Error())
		return
	}
	a.Devices.Apply()
	http.Redirect(w, r, profPath, http.StatusSeeOther)
}

// ---- labels (Settings › Security) ----

func (a *App) labelSave(w http.ResponseWriter, r *http.Request) {
	l := store.Label{ID: formID(r), Name: strings.TrimSpace(r.FormValue("name")), Inside: r.FormValue("inside") == "1"}
	labels, err := a.Store.Labels()
	if err != nil {
		back(w, r, secPath, "Error: "+err.Error())
		return
	}
	found := l.ID == 0
	taken := map[string]string{} // network -> label already using it
	for _, o := range labels {
		if o.ID == l.ID {
			found = true
			if o.Builtin() {
				l.Name = o.Name
			}
			continue
		}
		nets := strings.Fields(o.Nets)
		if o.ID == store.LabelHome {
			nets = a.Filter.ACL()
		}
		for _, n := range nets {
			taken[n] = o.Name
		}
	}
	if !found || l.ID == store.LabelHome {
		back(w, r, secPath, "Error: label not found")
		return
	}
	if l.Name == "" || len(l.Name) > 32 {
		back(w, r, secPath, "Error: enter a name (32 characters at most)")
		return
	}
	if t := strings.TrimSpace(r.FormValue("nets")); t != "" {
		nets, _, err := filter.ParseACL(t)
		if err != nil {
			back(w, r, secPath, "Error: "+err.Error())
			return
		}
		for _, n := range nets {
			if o := taken[n]; o != "" {
				back(w, r, secPath, fmt.Sprintf("Error: %s is already in label %s", n, o))
				return
			}
		}
		l.Nets = strings.Join(nets, " ")
	}
	if _, err := a.Store.SaveLabel(l); err != nil {
		back(w, r, secPath, "Error: a label with this name already exists")
		return
	}
	a.labelsApply(w, r, "Label saved (active within 5 seconds).")
}

func (a *App) labelDelete(w http.ResponseWriter, r *http.Request) {
	if err := a.Store.DeleteLabel(formID(r)); err != nil {
		back(w, r, secPath, "Error: "+err.Error())
		return
	}
	a.labelsApply(w, r, "Label removed: its devices are now Guests.")
}

func (a *App) labelsApply(w http.ResponseWriter, r *http.Request, msg string) {
	// first the views, then the access: a new network must not see the internal
	// values even for a few seconds
	err := a.Devices.Apply()
	if err == nil {
		err = a.Filter.WriteACL()
	}
	if err != nil {
		back(w, r, secPath, "Error: "+err.Error())
		return
	}
	back(w, r, secPath, msg)
}

// ---- distinct clients ----

func (a *App) clientsSave(w http.ResponseWriter, r *http.Request) {
	n, err := strconv.Atoi(strings.TrimSpace(r.FormValue("max")))
	if err != nil || n < 0 || n > 100000 {
		back(w, r, secPath, "Error: the threshold goes from 0 (off) to 100000")
		return
	}
	top, list := "0", "0"
	if r.FormValue("top") == "1" {
		top = "1"
	}
	if r.FormValue("list") == "1" {
		list = "1"
	}
	for k, v := range map[string]string{"clients_max": strconv.Itoa(n), "clients_top": top, "clients_list": list} {
		if err := a.Store.SetSetting(k, v); err != nil {
			back(w, r, secPath, "Error: "+err.Error())
			return
		}
	}
	if err := a.Devices.Clients.SetKeep(list == "1", top == "1"); err != nil {
		back(w, r, secPath, "Error: "+err.Error())
		return
	}
	back(w, r, secPath, "Saved.")
}

func (a *App) idAddrsSave(w http.ResponseWriter, r *http.Request) {
	n, err := strconv.Atoi(strings.TrimSpace(r.FormValue("max")))
	if err == nil {
		err = a.Devices.SetIDAddrsMax(n)
	} else {
		err = devices.ErrIDAddrs
	}
	if err != nil {
		back(w, r, secPath, "Error: "+err.Error())
		return
	}
	back(w, r, secPath, "Saved.")
}

// rankingsSave: whether the domain rankings go to disk.
func (a *App) rankingsSave(w http.ResponseWriter, r *http.Request) {
	on := r.FormValue("on") == "1"
	v, msg := "0", i18n.N("Domain rankings deleted from the disk: they stay in memory.")
	if on {
		v, msg = "1", i18n.N("Domain rankings saved on this server.")
	}
	err := a.Store.SetSetting(stats.DomainsSetting, v)
	if err == nil {
		err = a.Stats.SaveDomains(on)
	}
	if err != nil {
		back(w, r, secPath, "Error: "+err.Error())
		return
	}
	back(w, r, secPath, msg)
}

// topClients: the ranking with the device names.
func (a *App) topClients() []devices.TopClient {
	top := a.Devices.Clients.Top(a.TopN)
	names := map[int64]string{}
	devs, _ := a.Store.Devices()
	for _, d := range devs {
		names[d.ID] = d.Name
	}
	out := top[:0]
	for _, t := range top {
		if t.Dev != 0 {
			if t.Name = names[t.Dev]; t.Name == "" {
				continue // just deleted
			}
		}
		out = append(out, t)
	}
	return out
}
