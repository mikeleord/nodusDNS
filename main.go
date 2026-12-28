// nodusDNS: management app for the dnsdist + PowerDNS Recursor resolver.
package main

import (
	"bytes"
	"context"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"runtime/debug"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	_ "time/tzdata" // time zones for the profile schedules, even without tzdata in the system

	"nodusdns/deploy"
	"nodusdns/internal/auth"
	"nodusdns/internal/backup"
	"nodusdns/internal/certs"
	"nodusdns/internal/config"
	"nodusdns/internal/crowdsec"
	"nodusdns/internal/devices"
	"nodusdns/internal/dnscrypt"
	"nodusdns/internal/dohproxy"
	"nodusdns/internal/edition"
	"nodusdns/internal/filter"
	"nodusdns/internal/forwarder"
	"nodusdns/internal/health"
	"nodusdns/internal/listen"
	"nodusdns/internal/notify"
	"nodusdns/internal/outbound"
	"nodusdns/internal/pblog"
	"nodusdns/internal/plugins"
	"nodusdns/internal/querylog"
	"nodusdns/internal/realip"
	"nodusdns/internal/report"
	"nodusdns/internal/resolver"
	"nodusdns/internal/secret"
	"nodusdns/internal/stats"
	"nodusdns/internal/store"
	"nodusdns/internal/tlsui"
	"nodusdns/internal/watch"
	"nodusdns/internal/web"

	// official modules, built into nodusDNS (internal/plugins/official.go)
	_ "nodusdns/internal/modules/christmas"
	"nodusdns/internal/modules/queryhistory"
	_ "nodusdns/internal/modules/resources"
)

func main() {
	cfgPath := flag.String("config", "/etc/nodusdns/config.yaml", "configuration file (for development: -config config.yaml)")
	var listUsers, version, copyData bool
	var resetUser, reset2FA, exportDir, forward string
	flag.BoolVar(&listUsers, "users", false, "emergency: list the users and exit")
	flag.StringVar(&resetUser, "reset-password", "", "emergency: give this user a new password and exit")
	flag.StringVar(&reset2FA, "reset-2fa", "", "emergency: remove two-step verification from this user and exit")
	flag.BoolVar(&copyData, "backup", false, "save a full copy in <data_dir>/backups, as it is before an update, and exit; used by install.sh")
	flag.StringVar(&exportDir, "export-files", "", "write the system files (systemd units, dnsdist rules, CrowdSec files) into this folder and exit; used by install.sh")
	flag.StringVar(&forward, "forward", "", "relay to the DoQ forwarders listed in this file; used by nodusdns-forwarder.service")
	flag.BoolVar(&version, "version", false, "print the version and exit")
	flag.Parse()

	if version {
		fmt.Printf("%s %s %s (%s)\n", edition.Product, edition.Name(), edition.Version, edition.BuildDate)
		return
	}
	if exportDir != "" {
		names, err := deploy.Export(exportDir)
		if err != nil {
			log.Fatal(err)
		}
		fmt.Println(strings.Join(names, "\n"))
		return
	}

	if forward != "" {
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		if err := forwarder.Run(ctx, forward); err != nil {
			log.Fatal(err)
		}
		return
	}

	if copyData {
		cfg, err := config.Load(*cfgPath)
		if err != nil {
			log.Fatal(err)
		}
		p, err := backup.BeforeUpdate(cfg.DataDir)
		if err != nil {
			log.Fatalf("backup: %v", err)
		}
		fmt.Println(p)
		return
	}

	log.Printf("%s %s %s (built %s)", edition.Product, edition.Name(), edition.Version, edition.BuildDate)
	cfg, err := config.Load(*cfgPath)
	if err != nil {
		log.Fatal(err)
	}
	if recovery(cfg, listUsers, resetUser, reset2FA) {
		return
	}
	// memory reclaim gets more frequent before MemoryHigh (50%)
	if t := filter.MemTotal(); t > 0 && os.Getenv("GOMEMLIMIT") == "" {
		debug.SetMemoryLimit(t * 45 / 100)
	}
	if err := os.MkdirAll(cfg.DataDir, 0o755); err != nil {
		log.Fatal(err)
	}
	// ports and addresses chosen in the panel (Settings › Protocols)
	listenNow := applyListen(&cfg)

	// restore prepared by the Backup page: applied before opening the database
	if ok, err := backup.ApplyStaged(cfg.DataDir); err != nil {
		log.Printf("restore: %v", err)
	} else if ok {
		log.Print("backup restore applied")
	}

	db, err := store.Open(filepath.Join(cfg.DataDir, "nodusdns.db"), filter.Catalog)
	if err != nil {
		log.Fatal(err)
	}
	defer db.Close()
	// credentials encrypted in the database: the key is in <data_dir>/keys
	box, err := secret.Load(filepath.Join(cfg.DataDir, backup.KeysDir, "db.key"))
	if err != nil {
		log.Fatalf("credentials key: %v (see the manual, Troubleshooting)", err)
	}
	db.UseSecrets(box)

	fm, err := filter.New(db, cfg.DataDir, time.Duration(cfg.UpdateHours)*time.Hour)
	if err != nil {
		log.Fatal(err)
	}

	fm.PageAddr = cfg.DNSAddr
	fm.RunDir, fm.DnsdistRun = os.Getenv("RUNTIME_DIRECTORY"), cfg.DnsdistRun // /run/nodusdns, from systemd
	// outgoing proxy (Settings › Protocols): lists and certificates
	out, err := outbound.Open(cfg.DataDir)
	if err != nil {
		log.Printf("outbound proxy: %v (not using it)", err)
	}
	fm.SetTransport(out.Transport())

	if err := db.SeedUpstreams(resolver.Presets); err != nil {
		log.Fatal(err)
	}
	res, err := resolver.New(db, cfg.DataDir, cfg.RecursorAddr)
	if err != nil {
		log.Fatal(err)
	}
	res.NSAddr, res.ForwarderPort, res.DoHOut = cfg.DNSAddr, cfg.ForwarderPort, cfg.DoHOut
	listen.Reserve(cfg.ForwarderPort, cfg.DoHOut)
	if err := res.Apply(); err != nil {
		log.Printf("resolution: %v", err)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	fm.Resolve = res.LookupIPs
	go fm.Run(ctx)
	go res.Run(ctx)

	cm, err := certs.New(db, cfg.DataDir, cfg.TLSCert, cfg.RecursorAddr)
	if err != nil {
		log.Fatal(err)
	}
	cm.HTTP = &http.Client{Timeout: 2 * time.Minute, Transport: out.Transport()}
	_, cm.HTTPPort, _ = net.SplitHostPort(cfg.WebListen)
	cm.Box = box
	nt := notify.New(filepath.Join(cfg.DataDir, "notify.json"))
	nt.Box = box

	bm := &backup.Manager{Store: db, DataDir: cfg.DataDir}
	sealSecrets(db, bm, nt, cm)
	go cm.Run(ctx)
	go bm.Run(ctx)
	db.PruneDaily(400)

	hm := health.New(db, nt)
	setupHealth(hm, cfg, listenNow, fm, cm, bm)
	updatesHealth(hm, filepath.Join(cfg.DataDir, "updates"))
	go hm.Run(ctx)

	go nt.Run(ctx)
	wm := watch.New(db, nt.SendKind)
	wm.Lang = nt.Lang
	go wm.Run(ctx)

	dm := devices.New(db, cfg.DataDir, fm.Services, nt.SendKind)
	dm.Lang = nt.Lang
	dm.RunDir = os.Getenv("RUNTIME_DIRECTORY") // from systemd: /run/nodusdns
	dm.Clients.Known = wm.Known                // followed devices are not unknown
	if err := dm.Apply(); err != nil {
		log.Printf("devices: %v", err)
	}
	go dm.Run(ctx)
	rm := report.New(db, nt, hm, func() (int, int) { return dm.Clients.Count(time.Now()) })
	go rm.Run(ctx)
	fm.NetsChanged = dm.Apply
	go fm.RunDDNS(ctx)

	cs := crowdsec.New(db, os.Getenv("RUNTIME_DIRECTORY"))
	// the second level of DNS blocks depends on the CrowdSec switch
	fm.CrowdSecOn = cs.On
	if err := fm.WriteACL(); err != nil {
		log.Printf("abuse.txt: %v", err)
	}
	go cs.Run(ctx)
	crowdsecHealth(hm, cs)

	dc := dnscrypt.New(cfg.DataDir)
	go dc.Run(ctx, func() bool { return listenNow.On(listen.DNSCrypt) })

	st := stats.New(cfg.MaxDomains)
	dailyDone := make(chan struct{})
	if hs, err := db.HalfHours(time.Now().Add(-24 * time.Hour)); err != nil {
		log.Printf("24-hour chart: %v", err)
	} else {
		ps := make([]stats.Point, 0, len(hs))
		for _, h := range hs {
			ps = append(ps, stats.Point{Start: time.Unix(h.Start, 0), Total: uint64(h.Queries), Blocked: uint64(h.Blocked)})
		}
		st.Load(ps)
	}
	// rankings of the Dashboard: before the first query
	ranks := stats.NewRankDisk(db)
	st.Keep(ranks, db.Setting(stats.DomainsSetting, "0") == "1")
	dm.Clients.Keep(ranks)
	ranksDone := make(chan struct{})
	go ranks.Run(ctx, ranksDone)
	go st.PersistDaily(ctx, db.AddDaily, func(ps []stats.Point) error {
		hs := make([]store.HalfHour, 0, len(ps))
		for _, p := range ps {
			hs = append(hs, store.HalfHour{Start: p.Start.Unix(), Queries: int64(p.Total), Blocked: int64(p.Blocked)})
		}
		return db.SaveHalfHours(hs)
	}, dailyDone)
	qh := queryhistory.Default // official module: off until it is turned on in Plugins
	qh.Setup(cfg.DataDir, dm.Location)
	queryLogHealth(hm, qh.Status)
	ql := querylog.New() // off: it is turned on from the panel, for a short time
	ln, err := net.Listen("tcp", cfg.ProtobufListen)
	if err != nil {
		log.Fatal(err)
	}
	go func() {
		err := pblog.Serve(ln, func(m pblog.Message) {
			if m.QName == "" {
				return
			}
			if m.Type == pblog.TypeResponse {
				// answer changed by dnsdist after the alias / rebinding check
				if why, blocked := m.Blocked(cfg.BlockedTag); blocked {
					qh.Blocked(m, why)
					st.Reclassify(m.QName, m.QType)
					ql.Blocked(m.From, m.QName, m.QType)
				} else {
					qh.Answer(m)
				}
				return
			}
			if m.Type != pblog.TypeQuery {
				return
			}
			wm.Seen(m.From, m.Device) // only the time, only for followed devices
			dm.Clients.Seen(m.From, m.Device, time.Now())
			if ownProbe(m.QName, m.From, cfg.FilterAddr) {
				return // health checks are not traffic
			}
			why, blocked := m.Blocked(cfg.BlockedTag)
			st.AddQuery(m.QName, m.QType, blocked)
			ql.Add(m.From, m.Device, m.QName, m.QType, m.Proto, blocked)
			qh.Query(m, why, blocked)
		})
		log.Printf("protobuf: %v", err)
	}()
	log.Printf("protobuf listening on %s", cfg.ProtobufListen)

	app := &web.App{Stats: st, QueryLog: ql, Store: db, Filter: fm, TopN: cfg.TopN,
		Resolver: res, RecursorConf: cfg.RecursorConf, TLSCert: cfg.TLSCert, DNSAddr: cfg.DNSAddr,
		FilterAddr: cfg.FilterAddr, RecursorAddr: cfg.RecursorAddr, Certs: cm, Backup: bm, Health: hm, Notify: nt, Report: rm,
		TestInstance: cfg.TestInstance, Watch: wm, Devices: dm, DNSCrypt: dc, CrowdSec: cs,
		Outbound: out, OutboundTest: filter.Catalog[0].URL,
		Listen: web.Listen{WebListen: cfg.WebListen,
			WebTLSListen: cfg.WebTLSListen, HTTPRedirect: cfg.WebHTTPRedirect, DoHBackend: cfg.DoHBackend,
			ProtobufListen: cfg.ProtobufListen, Now: listenNow, Dir: cfg.DataDir}}
	go listen.Watch(cfg.DataDir, ctx.Done())
	// WebAssembly plugins: their rules go into plugin_block.cdb / plugin_allow.cdb
	if pm, err := plugins.Open(filepath.Join(cfg.DataDir, "plugins"), cfg.DataDir, plugins.Host{
		Services: func() map[string][]string {
			out := map[string][]string{}
			for _, s := range fm.Services() {
				out[s.ID] = s.Domains
			}
			return out
		},
		Totals: st.Totals,
		Top: func(n int) (q, b []plugins.Entry) {
			s := st.Snapshot(n)
			for _, c := range s.TopDomains {
				q = append(q, plugins.Entry{Domain: c.Name, Count: c.Count})
			}
			for _, c := range s.TopBlocked {
				b = append(b, plugins.Entry{Domain: c.Name, Count: c.Count})
			}
			return q, b
		},
		Alert:  nt.Send,
		Normal: filter.NormDomain,
	}); err != nil {
		log.Printf("plugins not available: %v", err)
	} else {
		app.Plugins = pm
		qh.Allow(func() bool { p, err := pm.Get(queryhistory.ID); return err == nil && p.Enabled })
		go pm.Run(ctx)
	}
	if db.UserCount() == 0 {
		app.SetupCode = auth.SetupCode()
		log.Printf("first setup: open the page and use the code %s", app.SetupCode)
	}
	go func() {
		for {
			db.PruneSessions(12*time.Hour, 7*24*time.Hour)
			if app.Plugins != nil { // the files expire also when the module is off
				if p, err := app.Plugins.Get(queryhistory.ID); err == nil {
					if err := qh.Expire([]byte(p.Config)); err != nil {
						log.Printf("query log: %v", err)
					}
				}
			}
			select {
			case <-ctx.Done():
				return
			case <-time.After(time.Hour):
			}
		}
	}()
	// a single certificate for panel and dnsdist (DoT, DoQ, DoH3)
	up := &tlsui.Provider{ACMEDir: filepath.Join(cfg.DataDir, "tls"), OwnDir: filepath.Join(cfg.DataDir, "ui-tls"),
		Names: func() []string { return uiNames(db, cfg) }}
	// HSTS sends to 443 also whoever types http://: only if the HTTPS page is there
	// and the HTTP one already redirects to it
	if _, port, _ := net.SplitHostPort(cfg.WebTLSListen); port == "443" && cfg.WebHTTPRedirect {
		up.HSTS = true
	}
	go func() {
		for {
			if err := up.Ensure(); err != nil {
				log.Printf("self-signed certificate: %v", err)
			}
			select {
			case <-ctx.Done():
				return
			case <-time.After(24 * time.Hour):
			}
		}
	}()
	var tlsSrv *http.Server
	if cfg.WebTLSListen != "off" && cfg.WebTLSListen != "" {
		_, tlsPort, _ := net.SplitHostPort(cfg.WebTLSListen)
		app.HTTPSAddr = func(r *http.Request) string {
			host := r.Host
			if h, _, err := net.SplitHostPort(r.Host); err == nil {
				host = h
			}
			if realip.Forwarded(r) { // the port is the one of the reverse proxy
				return "https://" + r.Host + "/"
			}
			return "https://" + net.JoinHostPort(host, tlsPort) + "/"
		}
		tlsSrv = &http.Server{Addr: cfg.WebTLSListen, TLSConfig: up.Config(), ConnContext: up.ConnContext, ReadHeaderTimeout: 5 * time.Second}
	}
	restart := make(chan struct{}, 1)
	app.Restart = func() {
		select {
		case restart <- struct{}{}:
		default:
		}
	}
	// with the block page the browsers of all blocked sites arrive here:
	// they refuse the certificate, and the log would fill with lines with their IP
	quiet := log.New(tlsNoise{}, "", 0)
	handler := app.Front(app.Handler())
	full := handler
	if cfg.DoHBackend != "" {
		if listenNow.On(listen.DoH) {
			dp := dohproxy.New(cfg.DoHBackend)
			dp.Help = app.DoHHelp
			full = dp.Wrap(handler)
			log.Printf("DoH from the HTTPS page (/dns-query) to dnsdist %s", cfg.DoHBackend)
		} else {
			full = dohproxy.Off(handler)
		}
	}
	// trusted proxies: the real address of whoever comes from there
	trusted := func(which string) realip.Nets {
		return cachedNets(func() string { return strings.Join(fm.Proxies(which), " ") })
	}
	behind := func(h http.Handler) http.Handler { return realip.Handler(trusted(filter.ProxyHTTP), h) }
	srv := &http.Server{
		ErrorLog:          quiet,
		Addr:              cfg.WebListen,
		Handler:           behind(viaProxy(full, handler)),
		ReadHeaderTimeout: 5 * time.Second,
	}
	if tlsSrv != nil {
		tlsSrv.Handler, tlsSrv.ErrorLog = up.Wrap(behind(full)), quiet
		if cfg.WebHTTPRedirect {
			_, port, _ := net.SplitHostPort(cfg.WebTLSListen)
			srv.Handler = behind(viaProxy(full, app.Front(httpsRedirect(func(r *http.Request) string { return app.RedirectURL(r, port) }, app.NoRedirect))))
		}
		go func() {
			log.Printf("web on https://%s", cfg.WebTLSListen)
			l, err := net.Listen("tcp", cfg.WebTLSListen)
			if err == nil {
				err = tlsSrv.ServeTLS(realip.Listener(l, trusted(filter.ProxyTCP)), "", "")
			}
			if err != http.ErrServerClosed {
				log.Printf("web HTTPS: %v", err)
			}
		}()
	}
	go func() {
		log.Printf("web on http://%s", cfg.WebListen)
		l, err := net.Listen("tcp", cfg.WebListen)
		if err == nil {
			err = srv.Serve(realip.Listener(l, trusted(filter.ProxyTCP)))
		}
		if err != http.ErrServerClosed {
			log.Fatal(err)
		}
	}()

	restarting := false
	select {
	case <-ctx.Done():
	case <-restart:
		restarting = true
	}
	stop() // stops the background jobs (and saves the day totals)
	log.Print("stopping")
	ln.Close()
	sctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	qh.CloseLive() // the open live views would hold the shutdown
	srv.Shutdown(sctx)
	if tlsSrv != nil {
		tlsSrv.Shutdown(sctx)
	}
	select {
	case <-dailyDone:
	case <-sctx.Done():
	}
	select {
	case <-ranksDone:
	case <-sctx.Done():
	}
	qh.Stop() // writes the rows still in memory
	if restarting {
		// non-zero exit code: systemd (Restart=on-failure) restarts the app
		db.Close()
		log.Print("restarting after the restore")
		os.Exit(75)
	}
}

// ownProbe: the "localhost" question that the health checks ask dnsdist
// every minute from this machine.
func ownProbe(qname string, from []byte, filterAddr string) bool {
	if strings.TrimSuffix(qname, ".") != "localhost" {
		return false
	}
	a, ok := netip.AddrFromSlice(from)
	if !ok {
		return false
	}
	me, err := netip.ParseAddrPort(filterAddr)
	return a.Unmap().IsLoopback() || err == nil && me.Addr().Unmap() == a.Unmap()
}

// viaProxy: on the HTTP port, whoever used HTTPS up to a trusted reverse proxy
// finds panel and DoH; the others go to plain (usually the redirect).
func viaProxy(full, plain http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if realip.Secure(r) {
			full.ServeHTTP(w, r)
			return
		}
		plain.ServeHTTP(w, r)
	})
}

// cachedNets rereads the list at most every 2 seconds.
func cachedNets(get func() string) realip.Nets {
	var mu sync.Mutex
	var at time.Time
	var nets []netip.Prefix
	return func() []netip.Prefix {
		mu.Lock()
		defer mu.Unlock()
		if time.Since(at) > 2*time.Second {
			nets, at = realip.ParseNets(get()), time.Now()
		}
		return nets
	}
}

// tlsNoise: the log of the web servers without the failed TLS connections.
type tlsNoise struct{}

func (tlsNoise) Write(b []byte) (int, error) {
	if !bytes.Contains(b, []byte("TLS handshake error")) {
		log.Print(strings.TrimSpace(string(b)))
	}
	return len(b), nil
}

// httpsRedirect: the HTTP port redirects everything to the HTTPS page, same
// path. ACME HTTP-01 challenges are not touched (404: lego needs them).
func httpsRedirect(base func(*http.Request) string, none http.HandlerFunc) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/.well-known/acme-challenge/") {
			http.NotFound(w, r)
			return
		}
		to := base(r)
		if to == "" {
			none(w, r)
			return
		}
		http.Redirect(w, r, strings.TrimSuffix(to, "/")+r.URL.RequestURI(), http.StatusMovedPermanently)
	})
}

// uiNames: names and addresses for the self-signed certificate of the page.
func uiNames(db *store.Store, cfg config.Config) []string {
	var out []string
	if n := db.Setting("server_name", ""); n != "" {
		out = append(out, n)
	}
	if h, err := os.Hostname(); err == nil {
		out = append(out, h)
	}
	out = append(out, cfg.DNSAddr, "127.0.0.1")
	if addrs, err := net.InterfaceAddrs(); err == nil {
		for _, a := range addrs {
			if ipn, ok := a.(*net.IPNet); ok && !ipn.IP.IsLoopback() && !ipn.IP.IsLinkLocalUnicast() {
				out = append(out, ipn.IP.String())
			}
		}
	}
	return out
}

// applyListen: listen.conf (ports changed from the panel) wins over
// config.yaml. Returns the configuration in use, for the panel.
func applyListen(cfg *config.Config) listen.Conf {
	port := func(hostport string, def int) int {
		if _, p, err := net.SplitHostPort(hostport); err == nil {
			if n, err := strconv.Atoi(p); err == nil {
				return n
			}
		}
		return def
	}
	now := listen.Conf{DNS: port(cfg.FilterAddr, 53), DoT: cfg.DoQPort, DoQ: cfg.DoQPort, HTTP: port(cfg.WebListen, 80), HTTPS: port(cfg.WebTLSListen, 443),
		DoH3: cfg.DoH3Port, DNSCrypt: listen.DNSCryptPort, Off: []string{listen.DNSCrypt}}
	lc, ok, err := listen.Read(cfg.DataDir)
	if err != nil {
		log.Printf("listen.conf: %v (using config.yaml)", err)
		return now
	}
	if !ok {
		return now
	}
	host := func(hostport string) string {
		h, _, _ := net.SplitHostPort(hostport)
		return h
	}
	cfg.WebListen = net.JoinHostPort(host(cfg.WebListen), strconv.Itoa(lc.HTTP))
	if cfg.WebTLSListen != "off" && cfg.WebTLSListen != "" {
		cfg.WebTLSListen = net.JoinHostPort(host(cfg.WebTLSListen), strconv.Itoa(lc.HTTPS))
	}
	cfg.DoQPort, cfg.DoH3Port = lc.DoQ, lc.DoH3
	h := "127.0.0.1"
	if len(lc.Addrs) > 0 {
		if a, err := netip.ParseAddr(lc.Addrs[0]); err == nil && !a.IsUnspecified() {
			h = lc.Addrs[0]
		}
	}
	cfg.FilterAddr = net.JoinHostPort(h, strconv.Itoa(lc.DNS))
	log.Printf("ports from the panel: %s", strings.Join(strings.Split(strings.TrimSpace(lc.Format()), "\n")[1:], " "))
	return lc
}

// sealSecrets encrypts the credentials left in plain text by an earlier
// version: in the database, in notify.json and in acme/secrets.json. First it makes a
// full automatic backup: if the backup fails it does not encrypt, and
// tries again at the next start.
func sealSecrets(db *store.Store, bm *backup.Manager, nt *notify.Notifier, cm *certs.Manager) {
	n, err := db.PlainSecrets()
	if err != nil {
		log.Printf("credentials: %v", err)
		return
	}
	if n+nt.PlainFields()+cm.PlainSecrets() == 0 {
		return
	}
	name, err := bm.Auto("before encryption")
	if err != nil {
		log.Printf("credentials: backup before encryption failed, they stay in clear text: %v", err)
		return
	}
	total := 0
	for _, s := range []struct {
		what string
		seal func() (int, error)
	}{{"database", db.SealSecrets}, {"notify.json", nt.SealFile}, {"acme/secrets.json", cm.SealSecrets}} {
		k, err := s.seal()
		if err != nil {
			log.Printf("credentials: encryption of %s failed, it stays in clear text: %v", s.what, err)
			continue
		}
		total += k
	}
	log.Printf("credentials: %d encrypted (backup from before: %s)", total, name)
}
