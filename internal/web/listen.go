package web

// Settings › Protocols: protocols on, ports and addresses on which
// nodusDNS listens, proxies in front and outgoing proxy.

import (
	"fmt"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"nodusdns/internal/filter"
	"nodusdns/internal/i18n"
	"nodusdns/internal/listen"
	"nodusdns/internal/outbound"
	"nodusdns/internal/resolver"
)

const protoPath = "/settings/protocols"

// publicPort: setting with the HTTPS port seen by the devices, empty = automatic.
const publicPort = "public_https_port"

// Listen: the values of config.yaml needed by the table.
type Listen struct {
	WebListen      string // HTTP page
	WebTLSListen   string // HTTPS page (and DoH)
	HTTPRedirect   bool
	DoHBackend     string
	ProtobufListen string
	Now            listen.Conf // in use now (listen.conf or config.yaml)
	Dir            string      // data_dir: listen.new, listen.confirm, listen.status
}

type ListenRow struct {
	What, Addr, Proto, Note string
	Off                     bool
}

// anyAddr: ":80" → "0.0.0.0:80" (and "[::]:80" if the machine has IPv6).
func anyAddrs(hostport string) []string {
	h, p, err := net.SplitHostPort(hostport)
	if err != nil {
		return []string{hostport}
	}
	if h != "" && h != "0.0.0.0" && h != "::" {
		return []string{hostport}
	}
	out := []string{net.JoinHostPort("0.0.0.0", p)}
	if hasIPv6() {
		out = append(out, net.JoinHostPort("::", p))
	}
	return out
}

func hasIPv6() bool {
	fi, err := os.Stat("/proc/net/if_inet6")
	return err == nil && fi.Size() > 0
}

func (a *App) listenRows() []ListenRow {
	l, now := a.Listen, a.Listen.Now
	_, certErr := os.Stat(a.TLSCert)
	var rows []ListenRow
	add := func(what, hostport, proto, note string, off bool) {
		for _, s := range anyAddrs(hostport) {
			rows = append(rows, ListenRow{What: what, Addr: s, Proto: proto, Note: note, Off: off})
		}
	}
	// DNS and encrypted protocols: on the chosen addresses
	dns := func(what string, port int, proto, note string, off bool) {
		if len(now.Addrs) == 0 {
			add(what, ":"+strconv.Itoa(port), proto, note, off)
		}
		for _, h := range now.Addrs {
			rows = append(rows, ListenRow{What: what, Addr: net.JoinHostPort(h, strconv.Itoa(port)), Proto: proto, Note: note, Off: off})
		}
	}
	dns(i18n.N("DNS"), now.DNS, "UDP, TCP", i18n.N("only from your networks"), false)
	for _, p := range listen.Protocols {
		if p == listen.DoH || !now.On(p) {
			continue
		}
		off := p != listen.DNSCrypt && certErr != nil
		note := ""
		if off {
			note = i18n.N("no certificate")
		}
		dns(protoInfo[p].name, now.Port(p), protoInfo[p].net, note, off)
	}
	if l.WebTLSListen != "" && l.WebTLSListen != "off" {
		if now.On(listen.DoH) {
			add(i18n.N("HTTPS panel and DNS-over-HTTPS (DoH)"), l.WebTLSListen, "TCP", i18n.N("DoH on /dns-query"), false)
		} else {
			add(i18n.N("HTTPS panel"), l.WebTLSListen, "TCP", "", false)
		}
	}
	if l.WebListen != "" {
		note := ""
		if l.HTTPRedirect && l.WebTLSListen != "" && l.WebTLSListen != "off" {
			note = i18n.N("redirects to HTTPS")
		}
		add(i18n.N("HTTP panel"), l.WebListen, "TCP", note, false)
	}
	local := i18n.N("internal only")
	rows = append(rows, ListenRow{What: i18n.N("Recursor"), Addr: a.RecursorAddr, Proto: "UDP, TCP", Note: local})
	if resolver.DoHForwarders(l.Dir) > 0 {
		rows = append(rows, ListenRow{What: i18n.N("dnsdist for the DoH forwarders"), Addr: a.Resolver.DoHOut, Proto: "UDP, TCP", Note: local})
	}
	if n := len(resolver.LocalForwarders(l.Dir)); n > 0 {
		rows = append(rows, ListenRow{What: i18n.N("DoQ forwarders"), Addr: fmt.Sprintf("127.0.0.1:%d…%d", a.Resolver.ForwarderPort, a.Resolver.ForwarderPort+n-1), Proto: "UDP, TCP", Note: local})
	}
	if l.DoHBackend != "" && now.On(listen.DoH) {
		rows = append(rows, ListenRow{What: i18n.N("dnsdist for the panel's DoH"), Addr: l.DoHBackend, Proto: "TCP", Note: local})
	}
	if l.ProtobufListen != "" {
		rows = append(rows, ListenRow{What: i18n.N("Query log from dnsdist"), Addr: l.ProtobufListen, Proto: "TCP", Note: local})
	}
	return rows
}

// ---- page ----

type protocolsData struct {
	Listen    []ListenRow
	Form      listenForm
	HasCert   bool
	ProxyHTTP string
	ProxyTCP  string
	Port      string // public HTTPS port, empty = automatic
	AutoPort  int
	Out       string // outgoing proxy, without password
}

func (a *App) protocolsPage(w http.ResponseWriter, r *http.Request) {
	a.renderTpl(w, r, "settings", "protocols", "Protocols", protocolsData{
		Listen: a.listenRows(), Form: a.listenForm(), HasCert: readCert(a.TLSCert).OK,
		ProxyHTTP: strings.Join(a.Filter.Proxies(filter.ProxyHTTP), "\n"),
		ProxyTCP:  strings.Join(a.Filter.Proxies(filter.ProxyTCP), "\n"),
		Port:      a.Store.Setting(publicPort, ""), AutoPort: a.autoDoHPort(),
		Out: a.Outbound.Redacted(),
	})
}

// proxiesSave: the proxies in front of nodusDNS to trust and the public HTTPS port.
func (a *App) proxiesSave(w http.ResponseWriter, r *http.Request) {
	port := strings.TrimSpace(r.FormValue("port"))
	if port != "" {
		n, err := strconv.Atoi(port)
		if err != nil || n < 1 || n > 65535 {
			back(w, r, protoPath, "Error: the port goes from 1 to 65535")
			return
		}
		port = strconv.Itoa(n)
	}
	old := a.Filter.Proxies(filter.ProxyHTTP)
	err := a.Filter.SetProxies(filter.ProxyHTTP, r.FormValue("http"))
	if err == nil {
		if err = a.Filter.SetProxies(filter.ProxyTCP, r.FormValue("tcp")); err != nil {
			a.Filter.SetProxies(filter.ProxyHTTP, strings.Join(old, " "))
		}
	}
	if err != nil {
		back(w, r, protoPath, "Error: "+err.Error())
		return
	}
	if err := a.Store.SetSetting(publicPort, port); err != nil {
		back(w, r, protoPath, "Error: "+err.Error())
		return
	}
	back(w, r, protoPath, "Proxies saved (active within 5 seconds).")
}

// outboundSave: the proxy to reach the Internet.
func (a *App) outboundSave(w http.ResponseWriter, r *http.Request) {
	u, err := a.Outbound.Merge(r.FormValue("proxy"))
	if err == nil && u != nil {
		err = outbound.Try(r.Context(), u, a.OutboundTest)
	}
	if err == nil {
		err = a.Outbound.Set(u)
	}
	switch {
	case err != nil:
		back(w, r, protoPath, "Error: "+err.Error())
	case u == nil:
		back(w, r, protoPath, "No proxy: nodusDNS connects directly.")
	default:
		back(w, r, protoPath, "Proxy tested and saved.")
	}
}

// ---- change of ports and addresses ----

type listenForm struct {
	Now     listen.Conf
	Addrs   string
	Pending *listen.Pending
	Status  string // outcome of the last change (listen-apply.sh)
	IPs     []string
	Rows    []protoRow
}

// protoRow: an encrypted protocol in the form.
type protoRow struct {
	ID, Name, Net, Note string
	On                  bool
	Port                int
}

type protoText struct{ name, net, note string }

var protoInfo = map[string]protoText{
	listen.DoT:      {"DNS-over-TLS (DoT)", "TCP", i18n.N("Android \"Private DNS\", Linux, many routers. Standard port 853.")},
	listen.DoH:      {"DNS-over-HTTPS (DoH)", "TCP", i18n.N("Browsers, Windows 11, iPhone and Mac. Uses the panel's HTTPS port.")},
	listen.DoH3:     {"DNS-over-HTTP/3 (DoH3)", "UDP", i18n.N("DoH over QUIC, for apps that try it on their own. Standard port 443.")},
	listen.DoQ:      {"DNS-over-QUIC (DoQ)", "UDP", i18n.N("AdGuard app, some routers. Standard port 853.")},
	listen.DNSCrypt: {"DNSCrypt", "UDP, TCP", i18n.N("dnscrypt-proxy and routers with OpenWrt. Does not use the certificate; works only from your networks.")},
}

func (a *App) listenForm() listenForm {
	f := listenForm{Now: a.Listen.Now, Addrs: strings.Join(a.Listen.Now.Addrs, " ")}
	if a.Listen.Dir != "" {
		if p, ok := listen.GetPending(a.Listen.Dir); ok {
			f.Pending = &p
		}
		f.Status = listenStatus(listen.Status(a.Listen.Dir))
	}
	for _, p := range listen.Protocols {
		t := protoInfo[p]
		f.Rows = append(f.Rows, protoRow{ID: p, Name: t.name, Net: t.net, Note: t.note, On: f.Now.On(p), Port: f.Now.Port(p)})
	}
	for _, ip := range listen.LocalAddrs() {
		if !ip.IsLoopback() && !ip.IsLinkLocalUnicast() {
			f.IPs = append(f.IPs, ip.String())
		}
	}
	return f
}

// listenStatus: the outcome written by listen-apply.sh, in words.
func listenStatus(s string) string {
	kv := map[string]string{}
	for _, l := range strings.Split(s, "\n") {
		if k, v, ok := strings.Cut(l, "="); ok {
			kv[k] = v
		}
	}
	if kv["state"] != "error" {
		return ""
	}
	return map[string]string{
		"format":  i18n.N("Last change refused: invalid file."),
		"config":  i18n.N("Last change undone: dnsdist did not accept the configuration. The previous ports are back."),
		"dnsdist": i18n.N("Last change undone: dnsdist did not start. The previous ports are back."),
		"dns":     i18n.N("Last change undone: the DNS did not answer on the new ports. The previous ports are back."),
		"panel":   i18n.N("Last change undone: the panel did not answer on the new port. The previous ports are back."),
	}[kv["reason"]]
}

func (a *App) listenSave(w http.ResponseWriter, r *http.Request) {
	if a.Listen.Dir == "" {
		back(w, r, protoPath, "Error: not available")
		return
	}
	if _, ok := listen.GetPending(a.Listen.Dir); ok {
		back(w, r, protoPath, "Error: a change is already waiting for confirmation")
		return
	}
	n := func(k string) int {
		s := strings.TrimSpace(r.FormValue(k))
		if s == "" {
			return 0 // DoQ and DoH3 like DoT and HTTPS; for the others Check refuses it
		}
		v, err := strconv.Atoi(s)
		if err != nil {
			return -1
		}
		return v
	}
	addrs, err := listen.ParseAddrs(r.FormValue("addrs"))
	if err != nil {
		back(w, r, protoPath, "Error: "+err.Error())
		return
	}
	next := listen.Conf{Addrs: addrs, DNS: n("dns"), DoT: n("dot"), DoQ: n("doq"), HTTP: n("http"), HTTPS: n("https"), DoH3: n("doh3"), DNSCrypt: n("dnscrypt")}
	for _, p := range listen.Protocols {
		if r.FormValue("on_"+p) != "1" {
			next.Off = append(next.Off, p)
		}
	}
	now := a.Listen.Now
	if next.Equal(now) {
		back(w, r, protoPath, "No changes.")
		return
	}
	if err := next.Check(listen.LocalAddrs()); err != nil {
		back(w, r, protoPath, "Error: "+err.Error())
		return
	}
	if err := listen.CheckFree(now, next); err != nil {
		back(w, r, protoPath, "Error: "+err.Error())
		return
	}
	if next.On(listen.DNSCrypt) && a.DNSCrypt != nil { // the keys must be there before dnsdist restarts
		if _, err := a.DNSCrypt.Ensure(); err != nil {
			back(w, r, protoPath, "Error: "+err.Error())
			return
		}
	}
	if err := listen.Request(a.Listen.Dir, now, next, true); err != nil {
		back(w, r, protoPath, "Error: "+err.Error())
		return
	}
	if next.WebChanged(now) {
		back(w, r, protoPath, fmt.Sprintf("Applying: in a few seconds open %s and confirm within 3 minutes, otherwise I go back to the previous ports.", newPanelURL(r, next.HTTPS)))
		return
	}
	back(w, r, protoPath, "Applying: dnsdist is restarting (a few seconds). Then confirm within 3 minutes, otherwise I go back to the previous ports.")
}

// newPanelURL: the panel address with the new HTTPS port.
func newPanelURL(r *http.Request, port int) string {
	host := r.Host
	if h, _, err := net.SplitHostPort(r.Host); err == nil {
		host = h
	}
	if port == 443 {
		return "https://" + strings.Trim(host, "[]") + protoPath
	}
	return "https://" + net.JoinHostPort(strings.Trim(host, "[]"), strconv.Itoa(port)) + protoPath
}

func (a *App) listenConfirm(w http.ResponseWriter, r *http.Request) {
	if err := listen.Confirm(a.Listen.Dir); err != nil {
		back(w, r, protoPath, "Error: "+err.Error())
		return
	}
	back(w, r, protoPath, "New ports confirmed.")
}

func (a *App) listenRevert(w http.ResponseWriter, r *http.Request) {
	if err := listen.Revert(a.Listen.Dir); err != nil {
		back(w, r, protoPath, "Error: "+err.Error())
		return
	}
	back(w, r, protoPath, "Going back to the previous ports (a few seconds).")
}

// pendingLeft: seconds left to confirm (for the banner).
func pendingLeft(p *listen.Pending) int {
	if p == nil {
		return 0
	}
	return max(0, int(time.Until(p.Deadline).Seconds()))
}
