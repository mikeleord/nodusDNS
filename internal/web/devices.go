package web

// Settings › Devices: addresses for classic DNS, DoT, DoQ and DoH,
// setup guides and profile for iPhone/iPad/Mac.

import (
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"html/template"
	"net"
	"net/http"
	"net/netip"
	"nodusdns/internal/filter"
	"nodusdns/internal/i18n"
	"nodusdns/internal/listen"
	"nodusdns/internal/store"
	"os"
	"strconv"
	"strings"
	"time"
)

type certInfo struct {
	OK       bool
	Names    []string
	NotAfter time.Time
	Err      string
}

// readCert reads the public certificate (the private key is not needed).
func readCert(path string) certInfo {
	b, err := os.ReadFile(path)
	if err != nil {
		return certInfo{Err: fmt.Sprintf(i18n.N("no certificate in %s"), path)}
	}
	blk, _ := pem.Decode(b)
	if blk == nil {
		return certInfo{Err: i18n.N("certificate not readable")}
	}
	c, err := x509.ParseCertificate(blk.Bytes)
	if err != nil {
		return certInfo{Err: err.Error()}
	}
	ci := certInfo{OK: time.Now().Before(c.NotAfter), NotAfter: c.NotAfter, Names: c.DNSNames}
	for _, ip := range c.IPAddresses {
		ci.Names = append(ci.Names, ip.String())
	}
	if len(ci.Names) == 0 && c.Subject.CommonName != "" {
		ci.Names = []string{c.Subject.CommonName}
	}
	if !ci.OK {
		ci.Err = i18n.N("certificate expired")
	}
	return ci
}

func (ci certInfo) covers(host string) bool {
	for _, n := range ci.Names {
		if strings.EqualFold(n, host) {
			return true
		}
		if strings.HasPrefix(n, "*.") {
			if _, rest, ok := strings.Cut(host, "."); ok && strings.EqualFold(rest, n[2:]) {
				return true
			}
		}
	}
	return false
}

type endpoint struct {
	Name, Value, Note string
	Bad               bool
}

type localAddr struct {
	IP, Kind string
	Answers  bool
}

// localAddrs: server addresses the devices can reach
// (no loopback, link-local and virtual container interfaces).
func localAddrs() []localAddr {
	var out []localAddr
	ifs, _ := net.Interfaces()
	for _, ifc := range ifs {
		if ifc.Flags&net.FlagUp == 0 || ifc.Flags&net.FlagLoopback != 0 {
			continue
		}
		n := ifc.Name
		if strings.HasPrefix(n, "docker") || strings.HasPrefix(n, "br-") || strings.HasPrefix(n, "veth") ||
			strings.HasPrefix(n, "virbr") || strings.HasPrefix(n, "lxc") || strings.HasPrefix(n, "cni") {
			continue
		}
		addrs, _ := ifc.Addrs()
		for _, ad := range addrs {
			pfx, err := netip.ParsePrefix(ad.String())
			if err != nil {
				continue
			}
			ip := pfx.Addr()
			if ip.IsLinkLocalUnicast() || ip.IsLoopback() {
				continue
			}
			kind := "(IPv4)"
			switch {
			case ip.Is6() && ip.IsPrivate():
				kind = i18n.N("(local IPv6)")
			case ip.Is6():
				kind = i18n.N("(public IPv6)")
			}
			out = append(out, localAddr{IP: ip.String(), Kind: kind})
		}
	}
	return out
}

// probeLocal tries a query on port 53 of each address, in
// parallel and with a short wait.
func probeLocal(list []localAddr) []localAddr {
	done := make(chan int, len(list))
	for i := range list {
		go func(i int) {
			list[i].Answers = probe53(list[i].IP)
			done <- i
		}(i)
	}
	for range list {
		<-done
	}
	return list
}

func probe53(ip string) bool {
	q := []byte{0x12, 0x34, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 9, 'l', 'o', 'c', 'a', 'l', 'h', 'o', 's', 't', 0, 0, 1, 0, 1}
	c, err := net.DialTimeout("udp", net.JoinHostPort(ip, "53"), time.Second)
	if err != nil {
		return false
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(800 * time.Millisecond))
	if _, err := c.Write(q); err != nil {
		return false
	}
	buf := make([]byte, 512)
	n, err := c.Read(buf)
	// REFUSED (rcode 5) = dnsdist is there but the address is not allowed
	return err == nil && n >= 12 && buf[0] == 0x12 && buf[1] == 0x34 && buf[3]&0x0f != 5
}

type devicesData struct {
	ServerName string // server name (domain of the certificate)
	Host       string // name used in the addresses (ServerName or IP)
	IP         string
	On         map[string]bool // protocols on
	DoH        string          // https://host[:port]/dns-query, with the public port
	Proxied    bool            // reverse proxy in front of panel and DoH
	DoTPort    int
	DoQ        string // quic://host[:port]
	Cert       certInfo
	CertMatch  bool
	Plain      []endpoint
	Encrypted  []endpoint
	Stamps     []endpoint
	Scope      string
	Public     string // public IP or name, if the service is exposed
	// for Firefox policies.json, administrators only
	Devices   []store.Device
	HomeNames []string
}

func (a *App) deviceInfo() devicesData {
	d := devicesData{ServerName: a.Store.Setting("server_name", ""), IP: a.DNSAddr, Scope: "network"}
	d.Host = d.ServerName
	if d.Host == "" {
		d.Host = a.DNSAddr
	}
	locals := probeLocal(localAddrs())
	// main IP: the first home IPv4 that really answers
	for _, la := range locals {
		if la.Answers && la.Kind == "(IPv4)" {
			d.IP = la.IP
			if d.ServerName == "" {
				d.Host = la.IP
			}
			break
		}
	}
	d.Cert = readCert(a.TLSCert)
	d.CertMatch = d.Cert.OK && d.Cert.covers(d.Host)
	for _, la := range locals {
		e := endpoint{Name: fmt.Sprintf(i18n.N("Classic DNS %s"), la.Kind), Value: la.IP}
		switch {
		case la.Answers:
			e.Note = i18n.N("port 53 · answers · for routers and devices without encrypted DNS")
		default:
			e.Note = i18n.N("port 53 · does NOT answer on this address (dnsdist is not listening or refuses it)")
			e.Bad = true
		}
		d.Plain = append(d.Plain, e)
	}
	if pub := a.Store.Setting("public_addr", ""); pub != "" {
		d.Public = pub
		d.Plain = append(d.Plain, endpoint{Name: i18n.N("Classic DNS from the Internet"), Value: pub,
			Note: i18n.N("port 53 · open only to trusted IPs: open to everyone it becomes an \"open resolver\" used for attacks"), Bad: true})
	}
	now := a.Listen.Now
	d.On, d.DoTPort = map[string]bool{}, now.Port(listen.DoT)
	for _, p := range listen.Protocols {
		d.On[p] = now.On(p)
	}
	suffix := func(p, std int) string { // ":8853", or nothing if it is the standard one
		if p != 0 && p != std {
			return ":" + strconv.Itoa(p)
		}
		return ""
	}
	port := func(proto string, std int) string { return suffix(now.Port(proto), std) }
	d.Proxied = a.proxied()
	doh := a.dohPort()
	dohHost := hostURL(d.Host) + suffix(doh, 443)
	d.DoH = "https://" + dohHost + "/dns-query"
	d.DoQ = "quic://" + hostURL(d.Host) + port(listen.DoQ, 853)
	// in the stamps the port is always there, the name with the port only if it is not 443
	at := func(proto string) string { return net.JoinHostPort(d.IP, strconv.Itoa(now.Port(proto))) }
	if d.On[listen.DoT] {
		d.Encrypted = append(d.Encrypted, endpoint{"DNS-over-TLS (DoT)", d.Host + port(listen.DoT, 853), i18n.N("TCP · Android \"Private DNS\", Linux, routers"), false})
		d.Stamps = append(d.Stamps, endpoint{"Stamp DoT", stamp(3, at(listen.DoT), d.Host, ""), "", false})
	}
	if d.On[listen.DoH] {
		// through a proxy or a router the port is not on this address: the
		// stamp has only the name, and the app looks it up
		addr := ""
		if !d.Proxied && doh == now.Port(listen.DoH) {
			addr = at(listen.DoH)
		}
		d.Encrypted = append(d.Encrypted, endpoint{"DNS-over-HTTPS (DoH)", d.DoH, i18n.N("TCP · browsers, Windows 11, iPhone and Mac"), false})
		d.Stamps = append(d.Stamps, endpoint{"Stamp DoH", stamp(2, addr, dohHost, "/dns-query"), i18n.N("for dnscrypt-proxy and apps that accept sdns://"), false})
	}
	if d.On[listen.DoH3] {
		d.Encrypted = append(d.Encrypted, endpoint{"DNS-over-HTTP/3 (DoH3)", "h3://" + hostURL(d.Host) + port(listen.DoH3, 443) + "/dns-query", i18n.N("UDP · AdGuard app"), false})
	}
	if d.On[listen.DoQ] {
		d.Encrypted = append(d.Encrypted, endpoint{"DNS-over-QUIC (DoQ)", d.DoQ, i18n.N("UDP · AdGuard app, some routers"), false})
		d.Stamps = append(d.Stamps, endpoint{"Stamp DoQ", stamp(4, at(listen.DoQ), d.Host, ""), "", false})
	}
	if d.On[listen.DNSCrypt] && a.DNSCrypt != nil {
		if s, err := a.DNSCrypt.Stamp(at(listen.DNSCrypt)); err == nil {
			d.Encrypted = append(d.Encrypted, endpoint{"DNSCrypt", s, i18n.N("UDP, TCP · dnscrypt-proxy, OpenWrt · only from your networks"), false})
		}
	}
	return d
}

// proxied: is there a reverse proxy in front of panel and DoH?
func (a *App) proxied() bool { return len(a.Filter.Proxies(filter.ProxyHTTP)) > 0 }

// dohPort: the port devices use for DoH. The one written in Settings ›
// Protocols, otherwise the automatic one.
func (a *App) dohPort() int {
	if p, _ := strconv.Atoi(a.Store.Setting(publicPort, "")); p > 0 {
		return p
	}
	return a.autoDoHPort()
}

// autoDoHPort: 443 behind a reverse proxy, otherwise the port of the HTTPS panel.
func (a *App) autoDoHPort() int {
	if a.proxied() {
		return 443
	}
	return a.Listen.Now.Port(listen.DoH)
}

// hostURL: an IPv6 in the addresses goes in square brackets.
func hostURL(h string) string {
	if a, err := netip.ParseAddr(h); err == nil && a.Is6() {
		return "[" + h + "]"
	}
	return h
}

// stamp creates a DNS Stamp (https://dnscrypt.info/stamps-specifications).
// Properties: DNSSEC + no log (not "no filter": we do filter).
func stamp(proto byte, addr, host, path string) string {
	lp := func(s string) []byte { return append([]byte{byte(len(s))}, s...) }
	b := []byte{proto, 3, 0, 0, 0, 0, 0, 0, 0}
	b = append(b, lp(addr)...)
	b = append(b, 0) // no certificate hash
	b = append(b, lp(host)...)
	if proto == 2 {
		b = append(b, lp(path)...)
	}
	return "sdns://" + base64.RawURLEncoding.EncodeToString(b)
}

func (a *App) devicesPage(w http.ResponseWriter, r *http.Request) {
	d := a.deviceInfo()
	if u, _ := userFrom(r); u.Role == store.RoleAdmin {
		devs, _ := a.Store.Devices()
		for _, x := range devs {
			if x.Enabled {
				d.Devices = append(d.Devices, x)
			}
		}
		d.HomeNames, _ = a.homeNames()
	}
	a.renderTpl(w, r, "devices", "devices", "Devices", d)
}

// serverNameSave: server name and public address (Settings › Certificates).
func (a *App) serverNameSave(w http.ResponseWriter, r *http.Request) {
	n := strings.ToLower(strings.Trim(strings.TrimSpace(r.FormValue("server_name")), "."))
	if n != "" {
		if _, err := netip.ParseAddr(n); err != nil && !validHost(n) {
			back(w, r, certsPath, "Error: invalid name, e.g. dns.yourdomain.com")
			return
		}
	}
	pub := strings.TrimSpace(r.FormValue("public_addr"))
	if pub != "" {
		if _, err := netip.ParseAddr(pub); err != nil && !validHost(pub) {
			back(w, r, certsPath, "Error: invalid public address")
			return
		}
	}
	a.Store.SetSetting("server_name", n)
	a.Store.SetSetting("public_addr", strings.ToLower(pub))
	back(w, r, certsPath, "Saved.")
}

func validIP(s string) bool { _, err := netip.ParseAddr(s); return err == nil }

func validHost(n string) bool {
	n = strings.ToLower(n)
	for _, l := range strings.Split(n, ".") {
		if l == "" || len(l) > 63 || strings.Trim(l, "abcdefghijklmnopqrstuvwxyz0123456789-") != "" {
			return false
		}
	}
	return true
}

// ---- Apple profile (.mobileconfig) ----

func uuid() string {
	var b [16]byte
	rand.Read(b[:])
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
	return fmt.Sprintf("%X-%X-%X-%X-%X", b[0:4], b[4:6], b[6:8], b[8:10], b[10:])
}

func xmlEsc(s string) string { return template.HTMLEscapeString(s) }

func (a *App) appleProfile(w http.ResponseWriter, r *http.Request) {
	d := a.deviceInfo()
	proto := r.FormValue("proto")
	path := ""
	// without a server name the address is the only thing the device has.
	// With a name no address goes in the profile: the one of the network card
	// is not reachable from outside, and the device would use only that
	ip, _ := netip.ParseAddr(d.Host)
	// with ?device=N the profile uses the addresses with the ID (administrators only)
	if u, _ := userFrom(r); u.Role == store.RoleAdmin && r.FormValue("device") != "" {
		id, _ := strconv.ParseInt(r.FormValue("device"), 10, 64)
		dev, ok := a.Store.Device(id)
		if !ok {
			http.NotFound(w, r)
			return
		}
		path += "/" + dev.Ident
		if proto == "tls" {
			d.Host = dev.Ident + "." + d.Host
		}
	}
	name := strings.TrimSpace(r.FormValue("name"))
	if name == "" {
		name = "nodusDNS"
	}
	if len(name) > 60 {
		name = name[:60]
	}
	// Apple profiles use DoT only on port 853
	tlsOK := d.On[listen.DoT] && d.DoTPort == 853
	if proto == "tls" && !tlsOK || proto != "tls" && !d.On[listen.DoH] {
		http.Error(w, i18n.T(reqLang(r), i18n.N("This protocol is off in Settings › Protocols")), http.StatusConflict)
		return
	}
	var dns string
	switch proto {
	case "tls":
		dns = "<key>DNSProtocol</key><string>TLS</string>\n<key>ServerName</key><string>" + xmlEsc(d.Host) + "</string>"
	default:
		proto = "https"
		dns = "<key>DNSProtocol</key><string>HTTPS</string>\n<key>ServerURL</key><string>" + xmlEsc(d.DoH+path) + "</string>"
	}
	if ip.IsValid() {
		dns += "\n<key>ServerAddresses</key><array><string>" + ip.String() + "</string></array>"
	}
	// a server that can be reached only from home: the profile applies only on
	// the chosen Wi-Fi networks, otherwise always
	var onDemand string
	if ssids := strings.FieldsFunc(r.FormValue("ssid"), func(c rune) bool { return c == ',' || c == '\n' }); len(ssids) > 0 {
		var list strings.Builder
		for _, s := range ssids {
			if s = strings.TrimSpace(s); s != "" {
				list.WriteString("<string>" + xmlEsc(s) + "</string>")
			}
		}
		onDemand = `<key>OnDemandRules</key><array>
<dict><key>Action</key><string>Connect</string><key>SSIDMatch</key><array>` + list.String() + `</array></dict>
<dict><key>Action</key><string>Disconnect</string></dict>
</array>`
	}
	id := strings.ReplaceAll(strings.ToLower(d.Host), ".", "-")
	body := `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
<key>PayloadContent</key>
<array>
<dict>
<key>DNSSettings</key>
<dict>
` + dns + `
</dict>
` + onDemand + `
<key>PayloadDisplayName</key><string>` + xmlEsc(name) + ` (` + strings.ToUpper(map[string]string{"https": "DoH", "tls": "DoT"}[proto]) + `)</string>
<key>PayloadIdentifier</key><string>nodusdns.` + id + `.dns.` + proto + `</string>
<key>PayloadType</key><string>com.apple.dnsSettings.managed</string>
<key>PayloadUUID</key><string>` + uuid() + `</string>
<key>PayloadVersion</key><integer>1</integer>
</dict>
</array>
<key>PayloadDescription</key><string>Encrypted DNS with filters and no logs, served by nodusDNS.</string>
<key>PayloadDisplayName</key><string>` + xmlEsc(name) + `</string>
<key>PayloadIdentifier</key><string>nodusdns.` + id + `</string>
<key>PayloadRemovalDisallowed</key><false/>
<key>PayloadType</key><string>Configuration</string>
<key>PayloadUUID</key><string>` + uuid() + `</string>
<key>PayloadVersion</key><integer>1</integer>
</dict>
</plist>
`
	w.Header().Set("Content-Type", "application/x-apple-aspen-config")
	w.Header().Set("Content-Disposition", `attachment; filename="nodusdns-`+proto+`.mobileconfig"`)
	w.Write([]byte(body))
}
