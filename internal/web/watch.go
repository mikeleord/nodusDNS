package web

// Settings › Watched devices: alert if a device of a child
// or a teenager has made no DNS queries for too many hours.

import (
	"fmt"
	"net/http"
	"net/netip"
	"strconv"
	"strings"

	"nodusdns/internal/store"
	"nodusdns/internal/watch"
)

const watchPath = "/settings/watched"

type watchRow struct {
	store.WatchDevice
	Threshold int // hours
}

type watchData struct {
	Devices  []watchRow
	List     []store.Device // devices of the list not watched yet
	Hours    int            // default threshold
	Channels bool
}

func (a *App) watchRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET "+watchPath, a.watchPage)
	mux.HandleFunc("POST "+watchPath+"/add", a.watchAdd)
	mux.HandleFunc("POST "+watchPath+"/update", a.watchUpdate)
	mux.HandleFunc("POST "+watchPath+"/delete", a.watchDelete)
	mux.HandleFunc("POST "+watchPath+"/threshold", a.watchHours)
}

func (a *App) watchReload() {
	if a.Watch != nil {
		a.Watch.Reload()
	}
}

func (a *App) watchPage(w http.ResponseWriter, r *http.Request) {
	d := watchData{Hours: a.Store.WatchHours(), Channels: a.Notify != nil && a.Notify.Conf().Any()}
	devs, _ := a.Store.WatchDevices()
	taken := map[int64]bool{}
	for _, x := range devs {
		taken[x.Device] = true
		d.Devices = append(d.Devices, watchRow{x, int(watch.Threshold(x, d.Hours).Hours())})
	}
	list, _ := a.Store.Devices()
	for _, x := range list {
		if !taken[x.ID] {
			d.List = append(d.List, x)
		}
	}
	a.renderTpl(w, r, "devices", "watched", "Watched devices", d)
}

// hoursValue: "" = default (0); otherwise 1-336 hours.
func hoursValue(s string) (int, bool) {
	s = strings.TrimSpace(s)
	if s == "" {
		return 0, true
	}
	h, err := strconv.Atoi(s)
	return h, err == nil && h >= 1 && h <= 24*14
}

func (a *App) watchAdd(w http.ResponseWriter, r *http.Request) {
	d := store.WatchDevice{}
	if s := r.FormValue("device"); s != "" { // from the list
		id, _ := strconv.ParseInt(s, 10, 64)
		dev, ok := a.Store.Device(id)
		if !ok {
			back(w, r, watchPath, "Error: choose a device")
			return
		}
		d.Device, d.Name = dev.ID, dev.Name
	} else {
		d.Name = strings.TrimSpace(r.FormValue("name"))
		if d.Name == "" || len(d.Name) > 64 {
			back(w, r, watchPath, "Error: enter a name (at most 64 characters)")
			return
		}
		ip, err := netip.ParseAddr(strings.TrimSpace(r.FormValue("ip")))
		if err != nil || ip.Zone() != "" || ip.IsUnspecified() || ip.IsLoopback() {
			back(w, r, watchPath, "Error: invalid IP address")
			return
		}
		d.IP = ip.Unmap().String()
	}
	kind := r.FormValue("kind")
	if kind != store.KindChild && kind != store.KindTeen {
		back(w, r, watchPath, "Error: invalid type")
		return
	}
	hours, ok := hoursValue(r.FormValue("hours"))
	if !ok {
		back(w, r, watchPath, "Error: the threshold goes from 1 to 336 hours")
		return
	}
	d.Kind, d.Hours = kind, hours
	if _, err := a.Store.AddWatchDevice(d); err != nil {
		if strings.Contains(err.Error(), "UNIQUE") {
			back(w, r, watchPath, "Error: that device or address is already watched")
			return
		}
		back(w, r, watchPath, "Error: "+err.Error())
		return
	}
	a.watchReload()
	back(w, r, watchPath, fmt.Sprintf("%s added.", d.Name))
}

func (a *App) watchUpdate(w http.ResponseWriter, r *http.Request) {
	id, _ := strconv.ParseInt(r.FormValue("id"), 10, 64)
	hours, ok := hoursValue(r.FormValue("hours"))
	if !ok {
		back(w, r, watchPath, "Error: the threshold goes from 1 to 336 hours")
		return
	}
	if err := a.Store.UpdateWatchDevice(id, r.FormValue("enabled") == "1", hours); err != nil {
		back(w, r, watchPath, "Error: "+err.Error())
		return
	}
	a.watchReload()
	back(w, r, watchPath, "Saved.")
}

func (a *App) watchDelete(w http.ResponseWriter, r *http.Request) {
	id, _ := strconv.ParseInt(r.FormValue("id"), 10, 64)
	if err := a.Store.DeleteWatchDevice(id); err != nil {
		back(w, r, watchPath, "Error: "+err.Error())
		return
	}
	a.watchReload()
	back(w, r, watchPath, "Removed.#alt")
}

func (a *App) watchHours(w http.ResponseWriter, r *http.Request) {
	h, ok := hoursValue(r.FormValue("hours"))
	if !ok || h == 0 {
		back(w, r, watchPath, "Error: the threshold goes from 1 to 336 hours")
		return
	}
	if err := a.Store.SetSetting("watch_hours", strconv.Itoa(h)); err != nil {
		back(w, r, watchPath, "Error: "+err.Error())
		return
	}
	back(w, r, watchPath, "Saved.")
}
