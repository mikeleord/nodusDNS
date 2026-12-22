package web

// Settings › Certificates: Let's Encrypt with DNS verification (Cloudflare,
// OVH, Hetzner, manual) or HTTP, automatic renewal, upload by hand.

import (
	"io"
	"net/http"
	"strings"
	"time"

	"nodusdns/internal/certs"
)

type certsData struct {
	Conf       certs.Conf
	Providers  []certs.Provider
	Secrets    map[string]map[string]string // only the non-secret fields; for the secrets "•" if present
	Status     certs.Status
	Cert       certs.Cert
	Renew      bool
	Auto       bool   // it renews by itself
	Method     string // name of the saved method
	CanRenew   bool
	Source     string
	ServerName string // name used in the device addresses
	Public     string // public IP or name
	AskDomain  bool   // the saved certificate is for another name: one can choose
}

func (a *App) certsPage(w http.ResponseWriter, r *http.Request) {
	if a.Certs == nil {
		http.Error(w, "certificates not available", http.StatusServiceUnavailable)
		return
	}
	d := certsData{Conf: a.Certs.Conf(), Providers: certs.Providers, Secrets: map[string]map[string]string{},
		Status: a.Certs.Status(), Cert: a.Certs.Current(), Source: a.Store.Setting("cert_source", ""),
		ServerName: a.Store.Setting("server_name", ""), Public: a.Store.Setting("public_addr", "")}
	d.Renew = certs.NeedsRenew(d.Cert, time.Now()) || (d.Cert.OK && d.Cert.DaysLeft() < 14)
	d.Auto = d.Source == "acme" && d.Conf.AutoRenew()
	if p, ok := certs.ProviderByID(d.Conf.Provider); ok && d.Source == "acme" {
		d.Method, d.CanRenew = p.Name, !d.Status.Running
	}
	if d.Conf.Domain == "" {
		d.Conf.Domain = d.ServerName
	}
	d.AskDomain = d.Conf.Domain != d.ServerName
	for _, p := range certs.Providers {
		s := a.Certs.Secrets(p.ID)
		show := map[string]string{}
		for _, f := range p.Fields {
			if f.Secret {
				if s[f.Key] != "" {
					show[f.Key] = "set"
				}
			} else {
				show[f.Key] = s[f.Key]
			}
		}
		d.Secrets[p.ID] = show
	}
	a.renderTpl(w, r, "settings", "certificates", "Certificates", d)
}

const certsPath = "/settings/certificates"

// certsSave saves configuration and provider data; with go=1 it also starts the request.
func (a *App) certsSave(w http.ResponseWriter, r *http.Request) {
	c := certs.Conf{
		Domain:   strings.ToLower(strings.Trim(strings.TrimSpace(r.FormValue("domain")), ".")),
		Wildcard: r.FormValue("wildcard") == "1",
		Email:    strings.TrimSpace(r.FormValue("email")),
		Provider: r.FormValue("provider"),
		Staging:  r.FormValue("staging") == "1",
		NoAuto:   r.FormValue("autorenew") != "1",
	}
	if n := a.Store.Setting("server_name", ""); c.Domain == "" {
		c.Domain = n
	} else if n == "" && validHost(c.Domain) {
		a.Store.SetSetting("server_name", c.Domain)
	}
	p, ok := certs.ProviderByID(c.Provider)
	if !ok {
		back(w, r, certsPath, "Error: choose how to verify the domain")
		return
	}
	if !p.Auto {
		c.NoAuto = false
	}
	if !p.Wildcard {
		c.Wildcard = false
	}
	vals := map[string]string{}
	for _, f := range p.Fields {
		vals[f.Key] = r.FormValue(p.ID + "_" + f.Key)
	}
	if err := a.Certs.SaveSecrets(p.ID, vals); err != nil {
		back(w, r, certsPath, "Error: "+err.Error())
		return
	}
	if err := a.Certs.SaveConf(c); err != nil {
		back(w, r, certsPath, "Error: "+err.Error())
		return
	}
	if err := certs.CheckConf(c, a.Certs.Secrets(p.ID)); err != nil {
		back(w, r, certsPath, "Saved, but something is missing: "+err.Error())
		return
	}
	if r.FormValue("go") != "1" {
		back(w, r, certsPath, "Saved.")
		return
	}
	if err := a.Certs.Start(); err != nil {
		back(w, r, certsPath, "Error: "+err.Error())
		return
	}
	back(w, r, certsPath, "Request started: follow the steps below.")
}

// certsRenew redoes the request at once with the saved data.
func (a *App) certsRenew(w http.ResponseWriter, r *http.Request) {
	if err := a.Certs.Start(); err != nil {
		back(w, r, certsPath, "Error: "+err.Error())
		return
	}
	back(w, r, certsPath, "Request started: follow the steps below.")
}

func (a *App) certsConfirm(w http.ResponseWriter, r *http.Request) {
	a.Certs.Confirm()
	back(w, r, certsPath, "Verification in progress.")
}

func (a *App) certsCancel(w http.ResponseWriter, r *http.Request) {
	a.Certs.Cancel()
	back(w, r, certsPath, "Request cancelled.")
}

func (a *App) certsUpload(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	read := func(field string) []byte {
		if f, _, err := r.FormFile(field + "_file"); err == nil {
			defer f.Close()
			b, _ := io.ReadAll(io.LimitReader(f, 256<<10))
			if len(strings.TrimSpace(string(b))) > 0 {
				return b
			}
		}
		return []byte(strings.TrimSpace(r.FormValue(field)) + "\n")
	}
	if err := r.ParseMultipartForm(1 << 20); err != nil && err != http.ErrNotMultipart {
		back(w, r, certsPath, "Error: "+err.Error())
		return
	}
	if err := a.Certs.Upload(read("chain"), read("key")); err != nil {
		back(w, r, certsPath, "Error: "+err.Error())
		return
	}
	back(w, r, certsPath, "Certificate uploaded: dnsdist will use it within a few seconds.")
}
