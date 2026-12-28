package web

// Block page. With the "block page" answer the blocked domains
// lead to the nodusDNS address: whoever opens them over HTTP sees this page.
//
// Ports 80 and 443 are the same as the panel and are split by name:
//   /.well-known/acme-challenge/   the Let's Encrypt HTTP challenges
//   panel IPs and names            the panel (from 80 it goes to HTTPS)
//   any other name                 the block page
//
// Over HTTPS the browser first warns that the certificate is not of that site: it
// cannot be avoided, nobody can have the certificate of someone else's site.

import (
	"html/template"
	"log"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"nodusdns/internal/filter"
	"nodusdns/internal/i18n"
	"nodusdns/internal/realip"
	"nodusdns/internal/store"
)

type blockPageConf struct {
	Title   string `json:"title"`
	Text    string `json:"text"`
	Contact string `json:"contact"`
	Reason  bool   `json:"reason"`
}

func (a *App) blockPageConf() blockPageConf {
	return blockPageConf{Title: a.Store.Setting("page_title", ""), Text: a.Store.Setting("page_text", ""),
		Contact: a.Store.Setting("page_contact", ""), Reason: a.Store.Setting("page_reason", "1") == "1"}
}

func cut(s string, n int) string {
	r := []rune(strings.TrimSpace(s))
	return string(r[:min(n, len(r))])
}

func (a *App) saveBlockPage(c blockPageConf) error {
	reason := "0"
	if c.Reason {
		reason = "1"
	}
	for k, v := range map[string]string{"page_title": cut(c.Title, 100), "page_text": cut(c.Text, 2000),
		"page_contact": cut(c.Contact, 200), "page_reason": reason} {
		if err := a.Store.SetSetting(k, v); err != nil {
			return err
		}
	}
	return nil
}

type blockPageData struct {
	blockPageConf
	Lang  string
	Host  string
	Href  template.URL // contact link, if it is an email or a website
	Why   []string
	Lines []string
}

func (a *App) renderBlockPage(w http.ResponseWriter, lang, host string, status int) {
	d := blockPageData{blockPageConf: a.blockPageConf(), Lang: lang, Host: host}
	if d.Reason {
		c := a.Filter.Check(host)
		for _, s := range c.Services {
			d.Why = append(d.Why, i18n.T(lang, i18n.N("Blocked service: %s"), s))
		}
		if c.Custom {
			d.Why = append(d.Why, i18n.T(lang, i18n.N("Blocked by whoever manages this network")))
		}
		if len(c.Lists) > 0 {
			d.Why = append(d.Why, i18n.T(lang, i18n.N("It is in a blocklist: %s"), strings.Join(c.Lists, ", ")))
		}
		if len(d.Why) == 0 {
			d.Why = append(d.Why, i18n.T(lang, i18n.N("Rules or schedule of this device")))
		}
	}
	for l := range strings.Lines(d.Text) {
		if l = strings.TrimSpace(l); l != "" {
			d.Lines = append(d.Lines, l)
		}
	}
	if c := d.Contact; !strings.ContainsAny(c, " \t\n") {
		if u, err := url.Parse(c); err == nil && (u.Scheme == "https" || u.Scheme == "http") && u.Host != "" {
			d.Href = template.URL(u.String())
		} else if i := strings.IndexByte(c, '@'); i > 0 && i < len(c)-1 {
			d.Href = template.URL("mailto:" + url.PathEscape(c) + "?subject=" + url.PathEscape(host))
		}
	}
	h := w.Header()
	h.Set("Content-Type", "text/html; charset=utf-8")
	h.Set("Cache-Control", "no-store")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'")
	w.WriteHeader(status)
	t := a.pages[lang+"|blocked"]
	if t == nil {
		t = a.pages[i18n.Fallback()+"|blocked"]
	}
	if err := t.ExecuteTemplate(w, "blocked", d); err != nil {
		log.Printf("block page: %v", err)
	}
}

// Front splits the panel ports: ACME challenges, block page, panel.
func (a *App) Front(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if a.Certs != nil && a.Certs.ServeChallenge(w, r) {
			return
		}
		host := hostOnly(r.Host)
		if a.panelHost(host) {
			next.ServeHTTP(w, r)
			return
		}
		// images, scripts and app requests: the error is enough
		if r.Method != http.MethodGet && r.Method != http.MethodHead || !strings.Contains(r.Header.Get("Accept"), "text/html") {
			w.Header().Set("Cache-Control", "no-store")
			w.WriteHeader(http.StatusForbidden)
			return
		}
		a.renderBlockPage(w, a.langFor(r, store.User{}), host, http.StatusForbidden)
	})
}

func hostOnly(hostport string) string {
	h := hostport
	if x, _, err := net.SplitHostPort(hostport); err == nil {
		h = x
	}
	return strings.ToLower(strings.TrimSuffix(strings.Trim(h, "[]"), "."))
}

// panelHost tells whether host is a panel name. When in doubt yes, so as not to
// lock anyone out: IPs, names without dots, machine name, names in the
// certificate, local zones and the names the administrator already logged in with.
// Without the block page all names lead to the panel, as always.
func (a *App) panelHost(host string) bool {
	if _, err := netip.ParseAddr(host); err == nil || !strings.Contains(host, ".") {
		return true
	}
	a.front.Lock()
	defer a.front.Unlock()
	a.front.refresh(a)
	if !a.front.on {
		return true
	}
	if h, _, _ := strings.Cut(host, "."); h == a.front.machine {
		return true
	}
	return under(host, a.front.names)
}

// refresh rereads the names if they are old; with the lock held.
func (f *frontCache) refresh(a *App) {
	if time.Since(f.at) > 5*time.Second {
		f.on, f.names, f.at = a.Filter.Mode() == filter.ModePage, a.panelNames(), time.Now()
	}
}

// under: host is one of the names, or below one of them.
func under(host string, names []string) bool {
	return slices.ContainsFunc(names, func(n string) bool { return host == n || strings.HasSuffix(host, "."+n) })
}

// homeSuffixes: endings that exist only inside a private network.
var homeSuffixes = []string{"lan", "home", "internal", "intranet", "private", "corp", "localdomain", "home.arpa"}

// RedirectURL: the HTTPS address for whoever arrives on port 80, "" if there is no
// name to send to. Behind a reverse proxy the port is the one of the proxy.
func (a *App) RedirectURL(r *http.Request, port string) string {
	host := a.redirectHost(r)
	if host == "" {
		return ""
	}
	if realip.Forwarded(r) {
		_, port, _ = net.SplitHostPort(r.Host)
		if n, err := strconv.Atoi(port); err != nil || n < 1 || n > 65535 {
			return "https://" + hostURL(host) + "/"
		}
	}
	return "https://" + net.JoinHostPort(host, port) + "/"
}

// redirectHost: the name to send whoever arrives on port 80 to. The one asked
// for if it is ours (see panelNames), an IP or a home network name; otherwise the
// server name. Empty if there is none: a name we do not know is never repeated.
func (a *App) redirectHost(r *http.Request) string {
	host := hostOnly(r.Host)
	if ip, err := netip.ParseAddr(host); err == nil {
		return ip.WithZone("").String()
	}
	if !validHost(host) {
		host = ""
	}
	a.front.Lock()
	a.front.refresh(a)
	names := a.front.names
	a.front.Unlock()
	if host != "" && (!strings.Contains(host, ".") || under(host, names) || under(host, homeSuffixes)) {
		return host
	}
	return a.Store.Setting("server_name", "")
}

// NoRedirect: the answer when there is no name to send to.
func (a *App) NoRedirect(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	http.Error(w, i18n.T(a.langFor(r, store.User{}), i18n.N("Open this address again with https:// in front.")), http.StatusMisdirectedRequest)
}

// frontCache: the panel names, reread every 5 seconds.
type frontCache struct {
	sync.Mutex
	at      time.Time
	on      bool
	machine string // machine name, without domain
	names   []string
}

func (a *App) panelNames() []string {
	if h, err := os.Hostname(); err == nil {
		a.front.machine, _, _ = strings.Cut(strings.ToLower(h), ".")
	}
	out := append([]string{"local", "localhost", a.Store.Setting("server_name", "")}, a.pageHosts()...)
	if a.Certs != nil {
		out = append(out, a.Certs.Current().Names...)
	}
	zones, _ := a.Store.Zones()
	for _, z := range zones {
		out = append(out, z.Name)
	}
	recs, _ := a.Store.LocalRecords()
	for _, r := range recs {
		out = append(out, r.Name)
	}
	for i, n := range out {
		out[i] = strings.ToLower(strings.TrimSuffix(strings.TrimPrefix(n, "*."), "."))
	}
	return slices.DeleteFunc(out, func(n string) bool { return n == "" })
}

// pageHosts: other panel names, written in the settings.
func (a *App) pageHosts() []string { return strings.Fields(a.Store.Setting("page_hosts", "")) }

// keepHost adds the name with which the panel is being used: turning on the
// block page it must keep leading here.
func (a *App) keepHost(hosts []string, r *http.Request) error {
	if h := hostOnly(r.Host); strings.Contains(h, ".") && !slices.Contains(hosts, h) {
		if d, ok := filter.NormDomain(h); ok {
			if _, err := netip.ParseAddr(h); err != nil {
				hosts = append(hosts, d)
			}
		}
	}
	a.front.Lock()
	a.front.at = time.Time{}
	a.front.Unlock()
	return a.Store.SetSetting("page_hosts", strings.Join(hosts, " "))
}

// ---- settings ----

const settingsPath = "/settings"

type blockPageForm struct {
	blockPageConf
	IPs     string // written by hand
	Auto    string // dns_addr
	V4, V6  string // in use
	Hosts   string
	BadPort int // HTTP port of the panel, if it is not 80
}

func (a *App) blockPageForm() blockPageForm {
	f := blockPageForm{blockPageConf: a.blockPageConf(), IPs: a.Store.Setting("page_ips", ""), Auto: a.Filter.PageAddr,
		Hosts: strings.Join(a.pageHosts(), "\n")}
	f.V4, f.V6 = a.Filter.PageIPs()
	if p := a.Listen.Now.HTTP; p != 0 && p != 80 {
		f.BadPort = p
	}
	return f
}

func (a *App) blockPageSave(w http.ResponseWriter, r *http.Request) {
	if err := a.Filter.SetPageIPs(r.FormValue("ips")); err != nil {
		back(w, r, settingsPath, "Error: "+err.Error())
		return
	}
	hosts, bad := domainList(r.FormValue("hosts"))
	err := a.keepHost(hosts, r)
	if err == nil {
		err = a.saveBlockPage(blockPageConf{Title: r.FormValue("title"), Text: r.FormValue("text"),
			Contact: r.FormValue("contact"), Reason: r.FormValue("reason") == "1"})
	}
	switch {
	case err != nil:
		back(w, r, settingsPath, "Error: "+err.Error())
	case len(bad) > 0:
		back(w, r, settingsPath, "Saved, but discarded because invalid: "+strings.Join(bad, ", "))
	default:
		back(w, r, settingsPath, "Block page saved.")
	}
}

func (a *App) blockPagePreview(w http.ResponseWriter, r *http.Request) {
	a.renderBlockPage(w, reqLang(r), "www.example.com", http.StatusOK)
}
