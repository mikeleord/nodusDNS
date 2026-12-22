package web

// Settings › Plugins: upload, turn on (granting the permissions),
// configure and remove the WebAssembly plugins (internal/plugins).

import (
	"context"
	"fmt"
	"io"
	"log"
	"net/http"
	"sort"

	"nodusdns/internal/plugins"
)

const pluginsPath = "/settings/plugins"

type pluginsData struct {
	Official []pluginCard // official modules, inside the binary
	Plugins  []pluginCard // uploaded WASM plugins
	Perms    map[string]string
	Off      bool // manager not available
}

// pluginCard: a tile of the page (the "plugincard" template).
type pluginCard struct {
	P     plugins.Plugin
	Perms map[string]string
}

func (a *App) pluginRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET "+pluginsPath, a.pluginsPage)
	mux.HandleFunc("POST "+pluginsPath+"/upload", a.pluginUpload)
	mux.HandleFunc("POST "+pluginsPath+"/{id}/enable", a.pluginEnable)
	mux.HandleFunc("POST "+pluginsPath+"/{id}/disable", a.pluginDisable)
	mux.HandleFunc("POST "+pluginsPath+"/{id}/configure", a.pluginConfig)
	mux.HandleFunc("POST "+pluginsPath+"/{id}/remove", a.pluginRemove)
}

func (a *App) pluginsPage(w http.ResponseWriter, r *http.Request) {
	d := pluginsData{Perms: plugins.PermNames, Off: a.Plugins == nil}
	if a.Plugins != nil {
		for _, p := range a.Plugins.List() {
			c := pluginCard{P: p, Perms: plugins.PermNames}
			if p.Official {
				d.Official = append(d.Official, c)
			} else {
				d.Plugins = append(d.Plugins, c)
			}
		}
	}
	a.renderTpl(w, r, "settings", "plugin", "Plugins", d)
}

func (a *App) pluginUpload(w http.ResponseWriter, r *http.Request) {
	if a.Plugins == nil {
		back(w, r, pluginsPath, "Error: plugins not available")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, plugins.MaxZip+1<<20)
	f, _, err := r.FormFile("file")
	if err != nil {
		back(w, r, pluginsPath, "Error: choose the plugin .zip file")
		return
	}
	defer f.Close()
	data, err := io.ReadAll(f)
	if err != nil {
		back(w, r, pluginsPath, "Error: "+err.Error())
		return
	}
	mf, err := a.Plugins.Install(data)
	if err != nil {
		back(w, r, pluginsPath, "Error: "+err.Error())
		return
	}
	back(w, r, pluginsPath, fmt.Sprintf("Plugin «%s» installed, off: check its permissions and turn it on.", mf.Name))
}

func (a *App) pluginEnable(w http.ResponseWriter, r *http.Request) {
	if a.Plugins == nil {
		http.NotFound(w, r)
		return
	}
	r.ParseForm()
	granted := r.Form["permission"]
	sort.Strings(granted)
	if err := a.Plugins.Enable(r.PathValue("id"), granted); err != nil {
		back(w, r, pluginsPath, "Error: "+err.Error())
		return
	}
	u, _ := userFrom(r)
	log.Printf("plugin %s turned on by %s", r.PathValue("id"), u.Username)
	go a.Plugins.Tick(context.WithoutCancel(r.Context())) // the rules apply at once, not at the next minute
	back(w, r, pluginsPath, "Plugin turned on.")
}

func (a *App) pluginDisable(w http.ResponseWriter, r *http.Request) {
	if a.Plugins == nil {
		http.NotFound(w, r)
		return
	}
	if err := a.Plugins.Disable(r.PathValue("id")); err != nil {
		back(w, r, pluginsPath, "Error: "+err.Error())
		return
	}
	go a.Plugins.Tick(context.WithoutCancel(r.Context()))
	back(w, r, pluginsPath, "Plugin turned off.")
}

func (a *App) pluginConfig(w http.ResponseWriter, r *http.Request) {
	if a.Plugins == nil {
		http.NotFound(w, r)
		return
	}
	if err := a.Plugins.SetConfig(r.PathValue("id"), r.FormValue("config")); err != nil {
		back(w, r, pluginsPath, "Error: "+err.Error())
		return
	}
	go a.Plugins.Tick(context.WithoutCancel(r.Context()))
	back(w, r, pluginsPath, "Configuration saved.")
}

func (a *App) pluginRemove(w http.ResponseWriter, r *http.Request) {
	if a.Plugins == nil {
		http.NotFound(w, r)
		return
	}
	id := r.PathValue("id")
	p, err := a.Plugins.Get(id)
	if err == nil {
		err = a.Plugins.Remove(id)
	}
	if err != nil {
		back(w, r, pluginsPath, "Error: "+err.Error())
		return
	}
	if p.Official {
		back(w, r, pluginsPath, "Old WASM plugin removed: the official module stays.")
		return
	}
	go a.Plugins.Tick(context.WithoutCancel(r.Context()))
	back(w, r, pluginsPath, "Plugin removed.")
}
