package web

import (
	"embed"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"io/fs"
	"log"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	"nodusdns/internal/auth"
	"nodusdns/internal/backup"
	"nodusdns/internal/certs"
	"nodusdns/internal/crowdsec"
	"nodusdns/internal/devices"
	"nodusdns/internal/dnscrypt"
	"nodusdns/internal/edition"
	"nodusdns/internal/filter"
	"nodusdns/internal/health"
	"nodusdns/internal/i18n"
	"nodusdns/internal/listen"
	qhist "nodusdns/internal/modules/queryhistory"
	"nodusdns/internal/notify"
	"nodusdns/internal/outbound"
	"nodusdns/internal/plugins"
	"nodusdns/internal/querylog"
	"nodusdns/internal/report"
	"nodusdns/internal/resolver"
	"nodusdns/internal/stats"
	"nodusdns/internal/store"
	"nodusdns/internal/watch"
)

//go:embed templates/*.html
var tplFS embed.FS

//go:embed static
var staticFS embed.FS

func pct(a, b uint64) int {
	if b == 0 {
		return 0
	}
	p := int(a * 100 / b)
	if a > 0 && p < 2 {
		p = 2 // always visible
	}
	return p
}

// groupNum writes n in groups of three digits: 1,234 in English, 1.234 in the
// other languages.
func groupNum(lang string, n uint64) string {
	sep := "."
	if lang == i18n.Base {
		sep = ","
	}
	s := strconv.FormatUint(n, 10)
	for i := len(s) - 3; i > 0; i -= 3 {
		s = s[:i] + sep + s[i:]
	}
	return s
}

var funcs = template.FuncMap{
	"ago": func(t time.Time) string {
		if t.IsZero() {
			return "never"
		}
		return time.Since(t).Round(time.Second).String() + " ago"
	},
	"when": func(s string) string {
		t, err := time.Parse(time.RFC3339, s)
		if err != nil {
			return "—"
		}
		return t.Local().Format("02/01 15:04")
	},
	"num64":    func(n uint64) string { return groupNum(i18n.Base, n) },
	"pct":      pct,
	"half":     func(n uint64) uint64 { return n / 2 },
	"rolename": func(r string) string { return roleNames[r] },
	"kb": func(n int64) string {
		if n >= 1<<20 {
			return fmt.Sprintf("%.1f MB", float64(n)/(1<<20))
		}
		return fmt.Sprintf("%d kB", (n+1023)/1024)
	},
	"daylabels": func(d []dayBar) []string {
		var out []string
		for i := 0; i < len(d); i += 7 {
			out = append(out, d[i].Day.Format("02/01"))
		}
		return out
	},
	"hm":   func(t time.Time) string { return t.Local().Format("15:04") },
	"hm30": func(t time.Time) string { return t.Add(30 * time.Minute).Local().Format("15:04") },
	// share: exact share with one decimal (for the labels)
	"share": func(a, b uint64) string {
		if b == 0 {
			return "0"
		}
		return strconv.FormatFloat(float64(a)*100/float64(b), 'f', 1, 64)
	},
	"hasPrefix": strings.HasPrefix,
	"spark":     spark,
	"help":      func(string) template.HTML { return "" }, // the real one is in funcsFor
	"hours":     func(h int) string { return hoursText(i18n.Base, h) },
	"mins":      func(d time.Duration) int { return int(d.Minutes()) + 1 },
	"topmax": func(c []stats.Count) uint64 {
		var m uint64
		for _, x := range c {
			if x.Count > m {
				m = x.Count
			}
		}
		return m
	},
	// labels of the horizontal axis: one every 6 hours
	"xlabels": func(s []stats.Point) []string {
		var out []string
		for i := 0; i < len(s); i += 12 {
			out = append(out, s[i].Start.Local().Format("15:04"))
		}
		return append(out, "now#alt")
	},
	"num": func(n int) string { return groupNum(i18n.Base, uint64(n)) },
}

type App struct {
	Stats    *stats.Stats
	QueryLog *querylog.Log // temporary query log, in memory
	History  *qhist.Module // query log on disk (official module)
	Store    *store.Store
	Filter   *filter.Manager
	TopN     int

	Resolver     *resolver.Manager
	RecursorConf string // /etc/powerdns/recursor.yml (read only)
	TLSCert      string
	DNSAddr      string
	FilterAddr   string // dnsdist, for the Query tool
	RecursorAddr string
	Listen       Listen // listening addresses and ports (only to show)
	Certs        *certs.Manager
	Backup       *backup.Manager
	Health       *health.Manager
	Notify       *notify.Notifier
	Report       *report.Manager
	Plugins      *plugins.Manager  // WebAssembly plugins; nil = not available
	Watch        *watch.Manager    // followed devices; nil = page only
	DNSCrypt     *dnscrypt.Manager // DNSCrypt keys
	CrowdSec     *crowdsec.Manager // list of malicious addresses (optional)
	Outbound     *outbound.Proxy   // outgoing proxy
	OutboundTest string            // page to open to test it
	Devices      *devices.Manager  // devices, profiles and client counting
	Limiter      *auth.Limiter
	repeats      repeats // repeated blocks of the same address (panel login)
	twoFA        twoFAState
	TestInstance bool                         // «TEST INSTANCE» stripe at the top of the pages
	SetupCode    string                       // to create the first administrator
	HTTPSAddr    func(r *http.Request) string // HTTPS address of the page, "" if off
	Restart      func()                       // restarts the app (after a restore)

	pages  map[string]*template.Template // "<language>|<page>"
	jsKeys []string                      // app.js texts to translate
	front  frontCache                    // panel names, for the block page
}

// funcsFor: the template functions in language lang ({{t `text`}} translates).
func funcsFor(lang string) template.FuncMap {
	f := template.FuncMap{}
	for k, v := range funcs {
		f[k] = v
	}
	f["t"] = func(s string, args ...any) string { return i18n.T(lang, s, args...) }
	f["ago"] = func(t time.Time) string {
		if t.IsZero() {
			return i18n.T(lang, "never")
		}
		return i18n.T(lang, "%s ago", time.Since(t).Round(time.Second).String())
	}
	// help: the "?" button that opens the Manual at the right place, in another
	// tab so as not to lose what is being written
	f["help"] = func(at string) template.HTML {
		tip := template.HTMLEscapeString(i18n.T(lang, i18n.N("Open the Manual at this point")))
		return template.HTML(`<a class="help" href="/manual/` + template.HTMLEscapeString(at) + `" target="_blank" rel="noopener" title="` + tip + `" aria-label="` + tip + `">?</a>`)
	}
	f["num"] = func(n int) string { return groupNum(lang, uint64(n)) }
	f["num64"] = func(n uint64) string { return groupNum(lang, n) }
	f["hours"] = func(h int) string { return hoursText(lang, h) }
	f["rolename"] = func(r string) string { return i18n.T(lang, roleNames[r]) }
	return f
}

// addPages: pages of a module, with their templates in mfs (plus any
// common templates of the module in shared) on top of the core layout; one copy
// per language.
func (a *App) addPages(mfs fs.FS, dir string, shared []string, names ...string) {
	for _, l := range i18n.Langs() {
		for _, p := range names {
			files := append(append([]string{}, shared...), dir+"/"+p+".html")
			t := template.Must(template.New("").Funcs(funcsFor(l.Code)).ParseFS(tplFS, "templates/layout.html"))
			a.pages[l.Code+"|"+p] = template.Must(t.ParseFS(mfs, files...))
		}
	}
}

// page: the template in the language of the request.
func (a *App) page(r *http.Request, name string) *template.Template {
	if t := a.pages[reqLang(r)+"|"+name]; t != nil {
		return t
	}
	if t := a.pages[i18n.Fallback()+"|"+name]; t != nil {
		return t
	}
	return a.pages[i18n.Base+"|"+name]
}

func (a *App) Handler() http.Handler {
	a.pages = map[string]*template.Template{}
	a.addPages(tplFS, "templates", nil, "stats", "blocklist", "rules", "manual", "token", "services", "resolution", "localzones", "zone", "query", "querylog", "queryhistory", "querydomain", "settings", "protocols", "security", "devices", "certificates", "backup", "alerts", "users", "account", "twofactor", "plugin", "watched", "devicelist", "device", "profiles", "profile")
	for _, l := range i18n.Langs() {
		a.pages[l.Code+"|login"] = template.Must(template.New("").Funcs(funcsFor(l.Code)).ParseFS(tplFS, "templates/login.html"))
		a.pages[l.Code+"|blocked"] = template.Must(template.New("").Funcs(funcsFor(l.Code)).ParseFS(tplFS, "templates/blocked.html"))
		a.pages[l.Code+"|dohhelp"] = template.Must(template.New("").Funcs(funcsFor(l.Code)).ParseFS(tplFS, "templates/dohhelp.html"))
	}
	a.jsKeys = jsKeys()
	if a.QueryLog == nil {
		a.QueryLog = querylog.New()
	}
	if a.History == nil {
		a.History = qhist.Default
	}
	if a.Limiter == nil {
		a.Limiter = auth.NewLimiter()
		a.Limiter.Limits = a.loginLimits
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /login", a.loginPage)
	mux.HandleFunc("POST /login", a.loginPost)
	mux.HandleFunc("POST /logout", a.logout)
	mux.HandleFunc("GET /setup", a.setupPage)
	mux.HandleFunc("POST /setup", a.setupPost)
	mux.HandleFunc("GET /account", a.accountPage)
	mux.HandleFunc("POST /account", a.accountSave)
	mux.HandleFunc("POST /account/language", a.accountLang)
	mux.HandleFunc("POST /login/language", a.loginLang)
	mux.HandleFunc("GET "+twoFALogin, a.loginPage)
	mux.HandleFunc("POST "+twoFALogin, a.loginCode)
	mux.HandleFunc("POST "+twoFAPath+"/start", a.twoFAStart)
	mux.HandleFunc("POST "+twoFAPath+"/confirm", a.twoFAConfirm)
	mux.HandleFunc("POST "+twoFAPath+"/codes", a.twoFACodes)
	mux.HandleFunc("POST "+twoFAPath+"/disable", a.twoFAOff)
	a.pluginRoutes(mux)
	a.watchRoutes(mux)
	a.deviceRoutes(mux)
	a.filterRoutes(mux)
	mux.HandleFunc("GET /settings/users", a.usersPage)
	mux.HandleFunc("POST /settings/users/add", a.userAdd)
	mux.HandleFunc("POST /settings/users/update", a.userUpdate)
	mux.HandleFunc("POST /settings/users/delete", a.userDelete)
	mux.HandleFunc("POST /settings/users/2fa", a.userReset2FA)
	sub, _ := fs.Sub(staticFS, "static")
	files := http.StripPrefix("/static/", http.FileServerFS(sub))
	mux.HandleFunc("GET /static/", func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/") { // the files, not their list
			http.NotFound(w, r)
			return
		}
		files.ServeHTTP(w, r)
	})
	mux.HandleFunc("GET /{$}", a.statsPage)
	mux.HandleFunc("GET /api/stats", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(a.Stats.Snapshot(a.TopN))
	})
	mux.HandleFunc("GET /blocklist", a.blocklistPage)
	mux.HandleFunc("POST /blocklist/toggle", a.sourceToggle)
	mux.HandleFunc("POST /blocklist/add", a.sourceAdd)
	mux.HandleFunc("POST /blocklist/delete", a.sourceDelete)
	mux.HandleFunc("POST /blocklist/update", a.update)
	mux.HandleFunc("GET /blocklist/rules", a.rulesPage)
	mux.HandleFunc("POST /settings/security/anti-bypass", a.antiBypass)
	mux.HandleFunc("GET /manual", a.manualIndex)
	mux.HandleFunc("GET /manual/{chapter}", a.manualPage)
	mux.HandleFunc("POST /blocklist/limit", a.listLimit)
	mux.HandleFunc("POST /custom/add", a.customAdd)
	mux.HandleFunc("POST /custom/delete", a.customDelete)
	mux.HandleFunc("GET /services", a.servicesPage)
	mux.HandleFunc("POST /services", a.servicesSave)
	mux.HandleFunc("POST /services/safe-search", a.safeSave)
	mux.HandleFunc("GET /resolution", a.resolutionPage)
	mux.HandleFunc("POST /resolution/mode", a.resMode)
	mux.HandleFunc("POST /resolution/dns64", a.resDNS64)
	mux.HandleFunc("POST /resolution/cache", a.resCache)
	mux.HandleFunc("POST /resolution/advanced", a.resAdvanced)
	mux.HandleFunc("POST /resolution/upstream/toggle", a.upToggle)
	mux.HandleFunc("POST /resolution/upstream/proto", a.upProto)
	mux.HandleFunc("POST /resolution/upstream/add", a.upAdd)
	mux.HandleFunc("POST /resolution/upstream/delete", a.upDelete)
	mux.HandleFunc("POST /resolution/zone/add", a.zoneAdd)
	mux.HandleFunc("POST /resolution/zone/delete", a.zoneDelete)
	mux.HandleFunc("POST /resolution/record/add", a.recAdd)
	mux.HandleFunc("POST /resolution/record/delete", a.recDelete)
	mux.HandleFunc("GET /resolution/local-zones", a.localZonesPage)
	mux.HandleFunc("GET /resolution/zone-export", a.zoneExport)
	mux.HandleFunc("POST /resolution/zone-import", a.zoneImport)
	mux.HandleFunc("POST /resolution/local-zones/add", a.localZoneAdd)
	mux.HandleFunc("POST /resolution/local-zones/delete", a.localZoneDelete)
	mux.HandleFunc("GET /resolution/local-zones/{zone}", a.localZonePage)
	mux.HandleFunc("POST /resolution/local-zones/{zone}/ttl", a.localZoneTTL)
	mux.HandleFunc("POST /resolution/local-zones/{zone}/save", a.zoneRecSave)
	mux.HandleFunc("POST /resolution/local-zones/{zone}/delete", a.zoneRecDelete)
	mux.HandleFunc("POST /resolution/local-zones/{zone}/toggle", a.zoneRecToggle)
	mux.HandleFunc("GET /resolution/query", a.queryPage)
	mux.HandleFunc("GET "+regPath, a.regPage)
	mux.HandleFunc("POST "+regPath+"/start", a.regStart)
	mux.HandleFunc("POST "+regPath+"/stop", a.regStop)
	mux.HandleFunc("GET "+regPath+"/live", a.histLive)
	mux.HandleFunc("GET "+regPath+"/export", a.histExport)
	mux.HandleFunc("GET "+regPath+"/domain", a.histDomain)
	mux.HandleFunc("POST "+regPath+"/allow", a.histAllow)
	mux.HandleFunc("POST "+regPath+"/settings", a.histSettings)
	mux.HandleFunc("POST "+regPath+"/off", a.histOff)
	mux.HandleFunc("POST "+regPath+"/delete", a.histWipe)
	mux.HandleFunc("GET /settings", a.settingsPage)
	mux.HandleFunc("POST /settings", a.settingsSave)
	mux.HandleFunc("POST /settings/page", a.blockPageSave)
	mux.HandleFunc("GET /settings/page/preview", a.blockPagePreview)
	mux.HandleFunc("POST /settings/option", a.settingsOption)
	mux.HandleFunc("POST /settings/rankings", a.rankingsSave)
	mux.HandleFunc("GET /settings/devices", a.devicesPage)
	mux.HandleFunc("POST /settings/certificates/name", a.serverNameSave)
	mux.HandleFunc("GET /settings/devices/apple.mobileconfig", a.appleProfile)
	mux.HandleFunc("GET "+firefoxPath, a.firefoxPolicy)
	mux.HandleFunc("POST /settings/rebind", a.settingsRebind)
	mux.HandleFunc("GET /settings/security", a.securityPage)
	mux.HandleFunc("POST "+tokensPath, a.tokenAdd)
	mux.HandleFunc("POST "+tokensPath+"/revoke", a.tokenDelete)
	mux.HandleFunc("GET "+haZipPath, a.haDownload)
	mux.HandleFunc("POST /settings/security/login", a.loginLimitsSave)
	mux.HandleFunc("POST "+secPath+"/login/unblock", a.loginUnblock)
	mux.HandleFunc("POST /settings/security/2fa", a.twoFAPolicySave)
	mux.HandleFunc("POST "+secPath+"/abuse", a.abuseSave)
	mux.HandleFunc("POST "+secPath+"/crowdsec", a.crowdsecSave)
	mux.HandleFunc("POST "+secPath+"/crowdsec/toggle", a.crowdsecToggle)
	mux.HandleFunc("POST "+secPath+"/crowdsec/machine", a.crowdsecMachine)
	mux.HandleFunc("POST "+secPath+"/crowdsec/unblock", a.crowdsecUnban)
	mux.HandleFunc("POST "+secPath+"/ddns", a.ddnsAdd)
	mux.HandleFunc("POST "+secPath+"/ddns/delete", a.ddnsDelete)
	mux.HandleFunc("POST "+secPath+"/ddns/interval", a.ddnsEvery)
	mux.HandleFunc("POST "+secPath+"/abuse/toggle", a.abuseToggle)
	mux.HandleFunc("POST "+secPath+"/abuse/unblock", a.abuseFree)
	mux.HandleFunc("POST /settings/acl", a.settingsACL)
	mux.HandleFunc("POST /settings/encrypted-open", a.settingsCrypt)
	mux.HandleFunc("POST /settings/encrypted-limit", a.settingsPublicQPS)
	mux.HandleFunc("POST /settings/id-limit", a.settingsIDQPS)
	mux.HandleFunc("POST /settings/id-addresses", a.idAddrsSave)
	mux.HandleFunc("GET "+protoPath, a.protocolsPage)
	mux.HandleFunc("POST "+protoPath+"/proxy", a.proxiesSave)
	mux.HandleFunc("POST "+protoPath+"/outbound", a.outboundSave)
	mux.HandleFunc("POST /settings/listen", a.listenSave)
	mux.HandleFunc("POST /settings/listen/confirm", a.listenConfirm)
	mux.HandleFunc("POST /settings/listen/cancel", a.listenRevert)
	mux.HandleFunc("GET /settings/certificates", a.certsPage)
	mux.HandleFunc("POST /settings/certificates", a.certsSave)
	mux.HandleFunc("POST /settings/certificates/renew", a.certsRenew)
	mux.HandleFunc("POST /settings/certificates/confirm", a.certsConfirm)
	mux.HandleFunc("POST /settings/certificates/cancel", a.certsCancel)
	mux.HandleFunc("POST /settings/certificates/upload", a.certsUpload)
	mux.HandleFunc("GET /settings/alerts", a.alertsPage)
	mux.HandleFunc("POST /settings/alerts", a.alertsSave)
	mux.HandleFunc("GET /settings/backup", a.backupPage)
	mux.HandleFunc("GET /settings/backup/download", a.backupDownload)
	mux.HandleFunc("POST /settings/backup/now", a.backupNow)
	mux.HandleFunc("GET /settings/backup/copies/{name}", a.backupGet)
	mux.HandleFunc("POST /settings/backup/restore", a.backupRestore)
	return a.authMiddleware(mux)
}

type pageData struct {
	User    store.User
	Admin   bool
	Tab     string // active tab in the settings
	Page    string
	Title   string
	Status  filter.Status
	Refresh int // seconds between one automatic refresh and the next (0 = never)
	DNSAddr string
	Test    bool     // test instance: «TEST INSTANCE» stripe
	Silent  []string // followed devices without queries beyond the threshold
	Product string   // product name (edition.Product)
	Edition string   // "Community"
	EdID    string   // community
	Version string   // version of the binary, always visible to whoever logged in
	Built   string   // build date
	Lang    string   // page language (it, en, ro...)
	Langs   []i18n.Lang
	JST     string           // translations of the app.js texts (JSON)
	Pending *listen.Pending  // new ports to confirm (administrators only)
	Left    int              // seconds to confirm them
	Banners []plugins.Banner // plugin messages (dashboard only)
	Tiles   []plugins.Tile   // tiles of the enabled official modules (dashboard only)
	Paused  int              // minutes left to the end of the blocking pause
	RegOn   bool             // temporary query log on
	RegLeft int              // minutes to the end
	HistOn  bool             // query log on disk on
	RankOn  bool             // domain rankings on disk
	Data    any
}

var titles = map[string]string{"stats": "Dashboard", "manual": "Manual", "blocklist": "Blocklist", "services": "Services",
	"resolution": "Resolution", "devices": "Devices", "settings": "Settings"}

func (a *App) render(w http.ResponseWriter, r *http.Request, page string, data any) {
	a.renderTpl(w, r, page, page, titles[page], data)
}

// renderTpl: page is the highlighted menu item, tpl the template used.
func (a *App) renderTpl(w http.ResponseWriter, r *http.Request, page, tpl, title string, data any) {
	st := a.Filter.Status()
	pd := pageData{Page: page, Title: title, Status: st, Data: data, DNSAddr: a.DNSAddr, Tab: tpl, Test: a.TestInstance,
		Product: edition.Product, Edition: edition.Name(), EdID: edition.ID(), Version: edition.Version, Built: edition.BuildDate}
	pd.User, _ = userFrom(r)
	pd.Admin = pd.User.Role == store.RoleAdmin
	if pd.Admin && a.Listen.Dir != "" {
		if p, ok := listen.GetPending(a.Listen.Dir); ok {
			pd.Pending, pd.Left = &p, pendingLeft(&p)
		}
	}
	pd.Paused = minutesLeft(a.Filter.PausedUntil())
	if pd.User.Username != "" {
		pd.Silent = a.Store.SilentDevices()
	}
	if reg := a.QueryLog.State(); reg.On {
		pd.RegOn, pd.RegLeft = true, minutesLeft(reg.Until)
	}
	pd.HistOn = a.History.On()
	pd.RankOn = a.domainsSaved()
	if h, ok := data.(histData); ok && h.Live {
		st.Running, pd.Status.Running = false, false // a refresh would empty the live view
	}
	if page == "stats" {
		pd.Banners = a.Plugins.Banners()
		if pd.User.Username != "" {
			pd.Tiles = a.Plugins.Tiles()
		}
	}
	switch {
	case st.Running:
		pd.Refresh = 3
	case page == "stats":
		pd.Refresh = 10
	case tpl == "querylog" && pd.RegOn:
		pd.Refresh = 3
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	pd.Lang, pd.Langs, pd.JST = reqLang(r), i18n.Langs(), a.jsTexts(r)
	if err := a.page(r, tpl).ExecuteTemplate(w, "layout", pd); err != nil {
		log.Printf("web: %s: %v", page, err)
	}
}

// back answers a save: JSON if it comes from the page (fetch),
// otherwise a classic redirect (it also works without JavaScript).
func back(w http.ResponseWriter, r *http.Request, path, msg string) {
	ok := !strings.HasPrefix(msg, "Error") && !strings.HasPrefix(msg, "Not saved") && !strings.HasPrefix(msg, "Saved, but") && !strings.HasPrefix(msg, "Invalid address") && !strings.HasPrefix(msg, "Invalid domain") && !strings.HasPrefix(msg, "Invalid type")
	msg = i18n.T(reqLang(r), msg)
	if r.Header.Get("X-Fetch") == "1" {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{"ok": ok, "msg": msg})
		return
	}
	if msg != "" {
		// the query goes before the fragment: after the # the server never sees it
		path, frag, hasFrag := strings.Cut(path, "#")
		sep := "?"
		if strings.Contains(path, "?") {
			sep = "&"
		}
		path += sep + "msg=" + url.QueryEscape(msg)
		if !ok {
			path += "&err=1"
		}
		if hasFrag {
			path += "#" + frag
		}
		http.Redirect(w, r, path, http.StatusSeeOther)
		return
	}
	http.Redirect(w, r, path, http.StatusSeeOther)
}

func (a *App) domainsSaved() bool { return a.Store.Setting(stats.DomainsSetting, "0") == "1" }

func (a *App) statsPage(w http.ResponseWriter, r *http.Request) {
	d := statsData{Snapshot: a.Stats.Snapshot(a.TopN)}
	if a.Health != nil {
		d.Health, d.HealthAt = a.Health.Checks()
		d.HealthOn = true
	}
	d.Days, d.DaysMax = a.dailyBars(30)
	for _, b := range d.Days {
		d.DaysTotal += b.Total
		d.DaysBlock += b.Blocked
	}
	d.Clients, d.Unknown = a.Devices.Clients.Count(time.Now())
	d.UnknownMax = a.Devices.UnknownMax()
	if u, _ := userFrom(r); u.Role == store.RoleAdmin && a.Devices.TopOn() {
		d.TopOn, d.TopClients = true, a.topClients()
	}
	a.render(w, r, "stats", d)
}

// ---- blocklist ----

type blocklistData struct {
	AntiBypass bool
	Mode       string // answer for blocked domains
	Sources    []store.Source
	Check      *filter.CheckResult
	Limit      int // domain limit chosen, 0 = automatic
	LimitNow   int // limit in force
	LimitAuto  int
	Full       bool // some list was left out because of the limit or the memory
	Formats    []formatItem
	Hours      int   // every how many hours the lists are updated
	Intervals  []int // the possible choices
}

func (a *App) blocklistPage(w http.ResponseWriter, r *http.Request) {
	var d blocklistData
	var err error
	if d.Sources, err = a.Store.Sources(); err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	d.AntiBypass, d.Mode = a.Filter.AntiBypass(), a.Filter.Mode()
	d.Limit, d.LimitNow, d.LimitAuto = a.Filter.LimitSetting(), a.Filter.DomainLimit(), filter.AutoLimit()
	for _, s := range d.Sources {
		d.Full = d.Full || s.Enabled && (s.Error == filter.ErrLimit.Error() || s.Error == filter.ErrMemory.Error())
	}
	d.Formats, d.Hours, d.Intervals = listFormats, a.Filter.IntervalHours(), a.intervals()
	if q := strings.TrimSpace(r.URL.Query().Get("check")); q != "" {
		res := a.Filter.Check(q)
		d.Check = &res
	}
	a.render(w, r, "blocklist", d)
}

const rulesPath = "/blocklist/rules"

// rulesPage: Blocklist › Personal rules (blocks, exceptions, rules).
func (a *App) rulesPage(w http.ResponseWriter, r *http.Request) {
	d := struct {
		Block, Allow []string
		Rules        string
	}{Rules: a.Filter.Rules()}
	d.Block, _ = a.Store.Custom("block")
	d.Allow, _ = a.Store.Custom("allow")
	a.renderTpl(w, r, "blocklist", "rules", "Personal rules", d)
}

func formID(r *http.Request) int64 {
	id, _ := strconv.ParseInt(r.FormValue("id"), 10, 64)
	return id
}

func (a *App) sourceToggle(w http.ResponseWriter, r *http.Request) {
	on := r.FormValue("on") == "1"
	if err := a.Store.SetSourceEnabled(formID(r), on); err != nil {
		back(w, r, "/blocklist", "Error: "+err.Error())
		return
	}
	a.Filter.RebuildAsync()
	back(w, r, "/blocklist", "Lists updating.")
}

func (a *App) sourceAdd(w http.ResponseWriter, r *http.Request) {
	u, err := url.Parse(strings.TrimSpace(r.FormValue("url")))
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
		back(w, r, "/blocklist", "Invalid address: http:// or https:// is required")
		return
	}
	format := r.FormValue("format")
	if !filter.ValidFormat(format) {
		back(w, r, "/blocklist", "Error: unknown format")
		return
	}
	err = a.Store.AddSource(strings.TrimSpace(r.FormValue("name")), u.Host, u.String())
	switch {
	case errors.Is(err, store.ErrSourceName):
		back(w, r, "/blocklist", "Error: a list with this name already exists, choose another one.")
		return
	case errors.Is(err, store.ErrSourceURL):
		back(w, r, "/blocklist", "Error: this address is already among the lists.")
		return
	case err != nil:
		back(w, r, "/blocklist", "Error: "+err.Error())
		return
	}
	if err := a.Store.SetSourceFormat(a.Store.SourceIDByURL(u.String()), format); err != nil {
		back(w, r, "/blocklist", "Error: "+err.Error())
		return
	}
	a.Filter.RebuildAsync()
	back(w, r, "/blocklist", "List added, downloading.")
}

func (a *App) sourceDelete(w http.ResponseWriter, r *http.Request) {
	if err := a.Store.DeleteSource(formID(r)); err != nil {
		back(w, r, "/blocklist", "Error: "+err.Error())
		return
	}
	a.Filter.RebuildAsync()
	back(w, r, "/blocklist", "List removed.")
}

func (a *App) listLimit(w http.ResponseWriter, r *http.Request) {
	n := 0
	if v := strings.NewReplacer(",", "", ".", "", " ", "").Replace(r.FormValue("limit")); v != "" {
		var err error
		if n, err = strconv.Atoi(v); err != nil || n != 0 && (n < filter.MinLimit || n > filter.MaxLimit) {
			back(w, r, "/blocklist", "Error: the limit must be between 10,000 and 50,000,000 domains (empty = automatic).")
			return
		}
	}
	if err := a.Filter.SetLimit(n); err != nil {
		back(w, r, "/blocklist", "Error: "+err.Error())
		return
	}
	back(w, r, "/blocklist", "Limit saved, updating lists.")
}

func (a *App) antiBypass(w http.ResponseWriter, r *http.Request) {
	on := r.FormValue("on") == "1"
	if err := a.Filter.SetAntiBypass(on); err != nil {
		back(w, r, secPath, "Error: "+err.Error())
		return
	}
	msg := i18n.N("Anti-bypass protection turned off.")
	if on {
		msg = i18n.N("Anti-bypass protection turned on.")
	}
	back(w, r, secPath, msg)
}

func (a *App) update(w http.ResponseWriter, r *http.Request) {
	a.Filter.UpdateAsync()
	back(w, r, "/blocklist", "List download started.")
}

func (a *App) customAdd(w http.ResponseWriter, r *http.Request) {
	kind := r.FormValue("kind")
	if kind != "block" && kind != "allow" {
		back(w, r, rulesPath, "Invalid type")
		return
	}
	var bad []string
	for _, f := range strings.FieldsFunc(r.FormValue("domains"), func(c rune) bool {
		return c == ',' || c == ' ' || c == '\n' || c == '\r' || c == '\t'
	}) {
		d, ok := filter.NormDomain(f)
		if !ok {
			bad = append(bad, f)
			continue
		}
		a.Store.AddCustom(d, kind)
	}
	a.Filter.RebuildAsync()
	msg := "Saved."
	if len(bad) > 0 {
		msg = fmt.Sprintf("Saved. Ignored (invalid): %s", strings.Join(bad, ", "))
	}
	back(w, r, rulesPath, msg)
}

func (a *App) customDelete(w http.ResponseWriter, r *http.Request) {
	a.Store.DeleteCustom(r.FormValue("domain"), r.FormValue("kind"))
	a.Filter.RebuildAsync()
	back(w, r, rulesPath, "Removed.")
}

// ---- services ----

type svcGroup struct {
	Name     string
	On       int
	Services []svcItem
}
type svcItem struct {
	ID, Name string
	Icon     template.URL
	On       bool
}

// iconURL: SVG icon of the service as data URI for <img> (an SVG
// image cannot run scripts, so it is safe even if it comes from outside).
func iconURL(svg string) template.URL {
	if !strings.HasPrefix(strings.TrimSpace(svg), "<svg") {
		return ""
	}
	return template.URL("data:image/svg+xml;base64," + base64.StdEncoding.EncodeToString([]byte(svg)))
}

func (a *App) servicesPage(w http.ResponseWriter, r *http.Request) {
	enabled, _ := a.Store.EnabledServices()
	groups := a.serviceGroups(enabled)
	var safe []safeItem
	for _, e := range filter.SafeEngines {
		safe = append(safe, safeItem{e, a.Filter.SafeSetting(e.ID)})
	}
	a.render(w, r, "services", struct {
		Groups []svcGroup
		Count  int
		Safe   []safeItem
	}{groups, len(enabled), safe})
}

// serviceGroups: services of the registry split by group, with the active ones ticked.
func (a *App) serviceGroups(enabled map[string]bool) []svcGroup {
	byGroup := map[string][]svcItem{}
	for _, s := range a.Filter.Services() {
		byGroup[s.Group] = append(byGroup[s.Group], svcItem{s.ID, s.Name, iconURL(s.Icon), enabled[s.ID]})
	}
	var groups []svcGroup
	seen := map[string]bool{}
	for _, g := range filter.GroupOrder {
		if len(byGroup[g]) > 0 {
			groups = append(groups, svcGroup{filter.GroupNames[g], countOn(byGroup[g]), byGroup[g]})
			seen[g] = true
		}
	}
	var rest []string
	for g := range byGroup {
		if !seen[g] {
			rest = append(rest, g)
		}
	}
	sort.Strings(rest)
	for _, g := range rest {
		groups = append(groups, svcGroup{g, countOn(byGroup[g]), byGroup[g]})
	}
	return groups
}

func countOn(items []svcItem) int {
	n := 0
	for _, i := range items {
		if i.On {
			n++
		}
	}
	return n
}

type safeItem struct {
	filter.SafeEngine
	Mode string
}

func (a *App) safeSave(w http.ResponseWriter, r *http.Request) {
	if err := a.Filter.SetSafe(r.FormValue("id"), r.FormValue("mode")); err != nil {
		back(w, r, "/services", "Error: "+err.Error())
		return
	}
	back(w, r, "/services", "Safe search updated (active within 30 seconds).")
}

func (a *App) servicesSave(w http.ResponseWriter, r *http.Request) {
	r.ParseForm()
	if err := a.Store.SetServices(r.Form["svc"]); err != nil {
		back(w, r, "/services", "Error: "+err.Error())
		return
	}
	a.Filter.RebuildAsync()
	back(w, r, "/services", "Saved. Blocking is active within a minute.")
}

// ---- settings ----

type settingsData struct {
	Mode  string
	Block blockPageForm
}

func (a *App) settingsPage(w http.ResponseWriter, r *http.Request) {
	a.render(w, r, "settings", settingsData{
		Mode:  a.Filter.Mode(),
		Block: a.blockPageForm(),
	})
}

func (a *App) settingsACL(w http.ResponseWriter, r *http.Request) {
	text := r.FormValue("nets")
	if r.FormValue("reset") == "1" {
		text = ""
	}
	public, err := a.Filter.SetACL(text)
	if err == nil {
		err = a.Devices.Apply()
	}
	switch {
	case err != nil:
		back(w, r, secPath, "Error: "+err.Error())
	case len(public) > 0:
		back(w, r, secPath, "Saved. Warning, public networks: "+strings.Join(public, ", "))
	default:
		back(w, r, secPath, "Networks saved (active within 5 seconds).")
	}
}

func (a *App) settingsPublicQPS(w http.ResponseWriter, r *http.Request) {
	n, err := strconv.Atoi(strings.TrimSpace(r.FormValue("qps")))
	if err != nil || n < filter.PublicQPSMin || n > filter.PublicQPSMax {
		back(w, r, secPath, "Error: the limit must be between 5 and 10000 requests per second.")
		return
	}
	if err := a.Filter.SetPublicQPS(n); err != nil {
		back(w, r, secPath, "Error: "+err.Error())
		return
	}
	back(w, r, secPath, "Limit saved (active within 5 seconds).")
}

func (a *App) settingsIDQPS(w http.ResponseWriter, r *http.Request) {
	n, err := strconv.Atoi(strings.TrimSpace(r.FormValue("qps")))
	if err != nil || n < 0 || n > filter.IDQPSMax {
		back(w, r, secPath, "Error: the limit must be between 0 (off) and 10000 requests per second.")
		return
	}
	if err := a.Filter.SetIDQPS(n); err != nil {
		back(w, r, secPath, "Error: "+err.Error())
		return
	}
	back(w, r, secPath, "Limit saved (active within 5 seconds).")
}

func (a *App) settingsCrypt(w http.ResponseWriter, r *http.Request) {
	v := r.FormValue("mode")
	if err := a.Filter.SetCrypt(v); err != nil {
		back(w, r, secPath, "Error: "+err.Error())
		return
	}
	msg := i18n.N("Encrypted DNS is again reserved to your networks (within 5 seconds).")
	switch v {
	case filter.CryptAll:
		msg = i18n.N("Encrypted DNS open to everyone (within 5 seconds). Port 53 stays closed.")
	case filter.CryptDevices:
		msg = i18n.N("Encrypted DNS open to devices with an ID (within 5 seconds). Port 53 stays closed.")
	}
	path := secPath
	if r.FormValue("from") == "devices" {
		path = devPath
	}
	back(w, r, path, msg)
}

func (a *App) settingsOption(w http.ResponseWriter, r *http.Request) {
	if err := a.Filter.SetOption(r.FormValue("k"), r.FormValue("on") == "1"); err != nil {
		back(w, r, secPath, "Error: "+err.Error())
		return
	}
	back(w, r, secPath, "Saved (active within 5 seconds).")
}

func (a *App) settingsRebind(w http.ResponseWriter, r *http.Request) {
	bad, err := a.Filter.SetRebindOK(r.FormValue("domains"))
	switch {
	case err != nil:
		back(w, r, secPath, "Error: "+err.Error())
	case len(bad) > 0:
		back(w, r, secPath, "Saved, but discarded because invalid: "+strings.Join(bad, ", "))
	default:
		back(w, r, secPath, "Exceptions saved.")
	}
}

const secPath = "/settings/security"

type securityData struct {
	Tokens         []store.APIToken
	AntiBypass     bool
	CNAME, Rebind  bool
	RebindOK       string
	RebindDefaults []string
	ACL            string
	ACLDefault     []string
	Crypt          string
	Labels         []store.Label
	UnknownMax     int
	TopClients     bool
	SaveDomains    bool // domain rankings on disk
	ListClients    bool
	PublicQPS      int
	IDQPS          int
	IDAddrsMax     int
	LoginTries     int
	LoginRepeat    int // at which block in 24 hours the long block (or CrowdSec)
	LoginLong      int // hours of the long block
	LoginWait      int // minutes
	TwoFA          string
	DDNS           []store.DDNS
	DDNSMinutes    int
	DDNSEvery      []int
	Abuse          filter.Abuse
	Blocked        []filter.BlockedNet
	BlockedOK      bool
	LoginBlocked   []loginBlock
	AlsoBanned     map[string]string // rows above also banned by CrowdSec, see alsoBanned
	CrowdSec       crowdsec.Status
	Me2FA          bool // whoever is looking has already turned it on
}

func (a *App) securityPage(w http.ResponseWriter, r *http.Request) {
	tries, wait := a.loginLimits()
	repeat, long := a.loginRepeat()
	labels, _ := a.Store.Labels()
	tokens, _ := a.Store.APITokens()
	me, _ := userFrom(r)
	blocked, blockedOK := a.Filter.Blocked()
	logins := a.loginBlocks()
	ddns, _ := a.Store.DDNS()
	a.renderTpl(w, r, "settings", "security", "Security", securityData{
		Tokens:         tokens,
		AntiBypass:     a.Filter.AntiBypass(),
		CNAME:          a.Filter.Option(filter.OptCNAME),
		Rebind:         a.Filter.Option(filter.OptRebind),
		RebindOK:       strings.Join(a.Filter.RebindOK(), "\n"),
		RebindDefaults: filter.RebindDefaults,
		ACL:            strings.Join(a.Filter.ACL(), "\n"),
		ACLDefault:     filter.ACLDefault,
		Crypt:          a.Filter.Crypt(),
		Labels:         labels,
		UnknownMax:     a.Devices.UnknownMax(),
		TopClients:     a.Devices.TopOn(),
		SaveDomains:    a.domainsSaved(),
		ListClients:    a.Devices.ListOn(),
		PublicQPS:      a.Filter.PublicQPS(),
		IDQPS:          a.Filter.IDQPS(),
		IDAddrsMax:     a.Devices.IDAddrsMax(),
		LoginTries:     tries,
		LoginRepeat:    repeat,
		LoginLong:      int(long.Hours()),
		LoginWait:      int(wait.Minutes()),
		TwoFA:          a.twoFAPolicy(),
		DDNS:           ddns,
		DDNSMinutes:    a.Filter.DDNSMinutes(),
		DDNSEvery:      filter.DDNSEvery,
		Abuse:          a.Filter.Abuse(),
		Blocked:        blocked,
		BlockedOK:      blockedOK,
		LoginBlocked:   logins,
		AlsoBanned:     alsoBanned(a.CrowdSec.LocalNets(), blocked, logins),
		CrowdSec:       a.CrowdSec.Status(),
		Me2FA:          me.TOTP != "",
	})
}

// loginLimits: wrong attempts before the block and maximum block.
func (a *App) loginLimits() (int, time.Duration) {
	tries, wait := auth.DefaultTries, auth.DefaultWait
	if n, err := strconv.Atoi(a.Store.Setting("login_tries", "")); err == nil && n >= 3 && n <= 50 {
		tries = n
	}
	if n, err := strconv.Atoi(a.Store.Setting("login_wait", "")); err == nil && n >= 1 && n <= 1440 {
		wait = time.Duration(n) * time.Minute
	}
	return tries, wait
}

func (a *App) loginLimitsSave(w http.ResponseWriter, r *http.Request) {
	tries, err1 := strconv.Atoi(strings.TrimSpace(r.FormValue("tries")))
	wait, err2 := strconv.Atoi(strings.TrimSpace(r.FormValue("wait")))
	if err1 != nil || err2 != nil || tries < 3 || tries > 50 || wait < 1 || wait > 1440 {
		back(w, r, secPath, "Error: from 3 to 50 attempts and from 1 to 1440 minutes.")
		return
	}
	// long block: optional fields, empty = as before
	repeat, longDur := a.loginRepeat()
	long := int(longDur.Hours())
	err1, err2 = nil, nil
	if v := strings.TrimSpace(r.FormValue("repeat")); v != "" {
		repeat, err1 = strconv.Atoi(v)
	}
	if v := strings.TrimSpace(r.FormValue("long")); v != "" {
		long, err2 = strconv.Atoi(v)
	}
	if err1 != nil || err2 != nil || repeat == 1 || repeat < 0 || repeat > 20 || long < 1 || long > 720 {
		back(w, r, secPath, "Error: long block from the 2nd to the 20th block (0 = never), from 1 to 720 hours.")
		return
	}
	for k, v := range map[string]int{"login_tries": tries, "login_wait": wait, "login_repeat": repeat, "login_long": long} {
		if err := a.Store.SetSetting(k, strconv.Itoa(v)); err != nil {
			back(w, r, secPath, "Error: "+err.Error())
			return
		}
	}
	back(w, r, secPath, "Saved.")
}

func (a *App) settingsSave(w http.ResponseWriter, r *http.Request) {
	err := a.keepHost(a.pageHosts(), r)
	if err == nil {
		err = a.Filter.SetMode(r.FormValue("mode"))
	}
	if err != nil {
		back(w, r, "/settings", "Error: "+err.Error())
		return
	}
	back(w, r, "/settings", "Saved.")
}

// spark: the points of a tile line (X and Y between 0 and 1) for a
// 300×48 <polyline>; X < 0 is a gap, which closes the line and opens
// another one (several <polyline>, one per stretch).
func spark(l plugins.TileLine) []string {
	var out []string
	var b strings.Builder
	for i, x := range l.X {
		if x < 0 {
			if b.Len() > 0 {
				out = append(out, b.String())
				b.Reset()
			}
			continue
		}
		if b.Len() > 0 {
			b.WriteByte(' ')
		}
		fmt.Fprintf(&b, "%.1f,%.1f", x*300, 46-l.Y[i]*44)
	}
	if b.Len() > 0 {
		out = append(out, b.String())
	}
	return out
}
