package filter

// Networks dnsdist answers (ACL). The list goes into acl.txt, one network per
// line: nodusdns.lua rereads it every 5 seconds and applies it with setACL,
// without restarting dnsdist.

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"nodusdns/internal/store"
)

// ACLDefault: only private networks, as install.sh writes in dnsdist.conf.
var ACLDefault = []string{"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "169.254.0.0/16",
	"fc00::/7", "fe80::/10"}

// aclAlways: always allowed (the machine itself: health check, Query).
var aclAlways = []string{"127.0.0.0/8", "::1/128"}

// ParseACL checks a list of networks (one per line, or separated by spaces
// and commas). A bare IP means /32 or /128. It refuses networks that are too wide
// (0.0.0.0/0, ::/0 and the like): a DNS open to the Internet is used for
// attacks. public: the accepted networks that are not private.
func ParseACL(text string) (nets, public []string, err error) {
	seen := map[string]bool{}
	for _, f := range strings.FieldsFunc(text, func(c rune) bool { return c == ' ' || c == ',' || c == ';' || c == '\n' || c == '\r' || c == '\t' }) {
		var p netip.Prefix
		if strings.Contains(f, "/") {
			p, err = netip.ParsePrefix(f)
		} else {
			var a netip.Addr
			a, err = netip.ParseAddr(f)
			if err == nil && a.Zone() != "" {
				err = errors.New("zone")
			}
			if err == nil {
				p = netip.PrefixFrom(a, a.BitLen())
			}
		}
		if err != nil || !p.IsValid() {
			return nil, nil, fmt.Errorf("invalid network: %s", f)
		}
		p = p.Masked()
		if p.Addr().Is4In6() {
			return nil, nil, fmt.Errorf("invalid network: %s", f)
		}
		if (p.Addr().Is4() && p.Bits() < 8) || (p.Addr().Is6() && p.Bits() < 7) {
			return nil, nil, fmt.Errorf("network too wide: %s. For devices away from home use «Encrypted DNS from the Internet»", f)
		}
		s := p.String()
		if seen[s] {
			continue
		}
		seen[s] = true
		nets = append(nets, s)
		a := p.Addr()
		if !a.IsPrivate() && !a.IsLoopback() && !a.IsLinkLocalUnicast() && !shared(a) {
			public = append(public, s)
		}
	}
	if len(nets) == 0 {
		return nil, nil, errors.New("at least one network is needed")
	}
	return nets, public, nil
}

// shared: 100.64.0.0/10 (CGNAT, also used by Tailscale).
func shared(a netip.Addr) bool {
	return netip.MustParsePrefix("100.64.0.0/10").Contains(a)
}

// ACL: the networks of the Home label (without the always allowed ones).
func (m *Manager) ACL() []string {
	v := strings.Fields(m.st.Setting("dns_acl", ""))
	if len(v) == 0 {
		return append([]string(nil), ACLDefault...)
	}
	return v
}

// SetACL saves the list and passes it to dnsdist. Empty list = default.
func (m *Manager) SetACL(text string) (public []string, err error) {
	v := ""
	if strings.TrimSpace(text) != "" {
		nets, pub, err := ParseACL(text)
		if err != nil {
			return nil, err
		}
		v, public = strings.Join(nets, " "), pub
	}
	if err := m.st.SetSetting("dns_acl", v); err != nil {
		return nil, err
	}
	return public, m.writeACL()
}

// Who can use encrypted DNS (DoT, DoH, DoQ, DoH3) from outside the chosen
// networks. Classic DNS (port 53) always stays closed: with UDP the sender
// can be spoofed and the server would be used for attacks.
const (
	CryptClosed  = "0" // nobody
	CryptAll     = "1" // everyone
	CryptDevices = "2" // only the devices with an ID (Devices)
)

func (m *Manager) Crypt() string {
	switch v := m.st.Setting("public_tls", CryptClosed); v {
	case CryptAll, CryptDevices:
		return v
	}
	return CryptClosed
}

func (m *Manager) SetCrypt(v string) error {
	if v != CryptClosed && v != CryptAll && v != CryptDevices {
		return errors.New("invalid choice")
	}
	if err := m.st.SetSetting("public_tls", v); err != nil {
		return err
	}
	return m.writeACL()
}

// Limit of queries per second for each external address (encrypted DNS open).
const (
	PublicQPSDefault = 50
	PublicQPSMin     = 5
	PublicQPSMax     = 10000
)

func (m *Manager) PublicQPS() int {
	if n, err := strconv.Atoi(m.st.Setting("public_qps", "")); err == nil && n >= PublicQPSMin && n <= PublicQPSMax {
		return n
	}
	return PublicQPSDefault
}

func (m *Manager) SetPublicQPS(n int) error {
	if n < PublicQPSMin || n > PublicQPSMax {
		return errors.New("limit out of range")
	}
	if err := m.st.SetSetting("public_qps", strconv.Itoa(n)); err != nil {
		return err
	}
	return m.writeACL()
}

// Limit of queries per second for each device recognised by its ID
// (DoH path or server name), when it comes from outside the own networks.
// Wide on purpose: it is meant against an ID that ended up with others, not to slow down a
// phone. 0 = off.
const (
	IDQPSDefault = 200
	IDQPSMax     = 10000
)

func (m *Manager) IDQPS() int {
	if n, err := strconv.Atoi(m.st.Setting("id_qps", "")); err == nil && n >= 0 && n <= IDQPSMax {
		return n
	}
	return IDQPSDefault
}

func (m *Manager) SetIDQPS(n int) error {
	if n < 0 || n > IDQPSMax {
		return errors.New("limit out of range")
	}
	if err := m.st.SetSetting("id_qps", strconv.Itoa(n)); err != nil {
		return err
	}
	return m.writeACL()
}

// Trusted proxies (Settings › Protocols), two separate lists:
//   - ProxyHTTP: reverse proxies in front of the panel and DoH (X-Forwarded-For);
//   - ProxyTCP: proxies that send the PROXY protocol, also to dnsdist.
const (
	ProxyHTTP = "proxy_http"
	ProxyTCP  = "proxy_tcp"
)

// Proxies: the networks of a list.
func (m *Manager) Proxies(which string) []string { return strings.Fields(m.st.Setting(which, "")) }

// SetProxies saves a list; empty = no proxy. For the PROXY protocol
// no addresses of this machine: from whoever is listed dnsdist accepts only
// queries with the header, and the panel itself would be left without DNS.
func (m *Manager) SetProxies(which, text string) error {
	if which != ProxyHTTP && which != ProxyTCP {
		return errors.New("unknown list")
	}
	var nets []string
	if strings.TrimSpace(text) != "" {
		var err error
		if nets, _, err = ParseACL(text); err != nil {
			return err
		}
	}
	own := []netip.Addr{netip.MustParseAddr("127.0.0.1"), netip.MustParseAddr("::1")}
	if addrs, err := net.InterfaceAddrs(); err == nil {
		for _, a := range addrs {
			if n, ok := a.(*net.IPNet); ok {
				if ip, ok := netip.AddrFromSlice(n.IP); ok {
					own = append(own, ip.Unmap())
				}
			}
		}
	}
	for _, n := range nets {
		p := netip.MustParsePrefix(n)
		if p.Addr().Is4() && p.Bits() < 24 || p.Addr().Is6() && p.Bits() < 64 {
			return fmt.Errorf("network too wide for a proxy: %s. Enter its address", n)
		}
		if which == ProxyTCP && slices.ContainsFunc(own, p.Contains) {
			return fmt.Errorf("%s includes this machine: the PROXY protocol needs a proxy on another address", n)
		}
	}
	if err := m.st.SetSetting(which, strings.Join(nets, " ")); err != nil {
		return err
	}
	return m.writeACL()
}

// WriteACL after a change to the labels.
func (m *Manager) WriteACL() error { return m.writeACL() }

// ownNets: the networks of all labels, with the addresses of the DDNS names.
func (m *Manager) ownNets() ([]string, error) {
	all := m.ACL()
	labels, err := m.st.Labels()
	if err != nil {
		return nil, err
	}
	for _, l := range labels {
		if l.ID != store.LabelHome {
			all = append(all, strings.Fields(l.Nets)...)
		}
		dyn, err := m.st.DDNSNets(l.ID)
		if err != nil {
			return nil, err
		}
		all = append(all, dyn...)
	}
	return all, nil
}

// IsOwn: does the address belong to one of the own networks (ACL, labels, DDNS
// names), to this machine or to a trusted proxy? These are never blocked
// for long and are not passed to CrowdSec.
func (m *Manager) IsOwn(ip string) bool {
	a, err := netip.ParseAddr(ip)
	if err != nil {
		return false
	}
	a = a.Unmap().WithZone("")
	nets, err := m.ownNets()
	if err != nil {
		return false
	}
	all := append(append(append(append([]string{}, nets...), aclAlways...), ownAddrs()...), m.Proxies(ProxyTCP)...)
	for _, n := range append(all, m.Proxies(ProxyHTTP)...) {
		if p, err := netip.ParsePrefix(n); err == nil && p.Contains(a) {
			return true
		}
	}
	return false
}

// writeACL: networks of all labels + loopback + addresses of the machine.
func (m *Manager) writeACL() error {
	nets, err := m.ownNets()
	if err != nil {
		return err
	}
	all := append(append(append([]string{}, aclAlways...), nets...), ownAddrs()...)
	slices.Sort(all)
	all = slices.Compact(all)
	head := "# generated by nodusDNS, do not edit\n"
	// the option lines are read by nodusdns.lua
	switch m.Crypt() {
	case CryptAll:
		head += "# encrypted-open=1\n"
	case CryptDevices:
		head += "# encrypted-devices=1\n"
	}
	// the limit for whoever comes from outside without ID applies in both modes
	head += "# encrypted-limit=" + strconv.Itoa(m.PublicQPS()) + "\n# id-limit=" + strconv.Itoa(m.IDQPS()) + "\n"
	for _, n := range m.Proxies(ProxyTCP) {
		head += "# proxy=" + n + "\n"
	}
	if err := writeAtomic(filepath.Join(m.dir, "acl.txt"), []byte(head+strings.Join(all, "\n")+"\n")); err != nil {
		return err
	}
	if err := m.writeAllowlist(nets); err != nil {
		return err
	}
	return m.writeAbuse() // the own networks are usually never blocked
}

// AllowlistFile: the networks CrowdSec must never ban, for the script
// in deploy/crowdsec that copies them into its allowlist.
const AllowlistFile = "crowdsec-allowlist.txt"

// writeAllowlist: own networks (ACL, labels, DDNS names), loopback,
// addresses of the machine and trusted proxies. Never anything else: a 4G address is
// shared with many strangers and must not be sheltered from CrowdSec. The file
// is rewritten only if it changes, because a .path unit watches it.
func (m *Manager) writeAllowlist(nets []string) error {
	all := append(append(append(append([]string{}, aclAlways...), nets...), ownAddrs()...), m.Proxies(ProxyTCP)...)
	all = append(all, m.Proxies(ProxyHTTP)...)
	var ok []string
	for _, n := range all {
		if p, err := netip.ParsePrefix(n); err == nil {
			ok = append(ok, p.Masked().String())
		}
	}
	slices.Sort(ok)
	txt := "# generated by nodusDNS: networks never to ban in CrowdSec, do not edit\n" + strings.Join(slices.Compact(ok), "\n") + "\n"
	path := filepath.Join(m.dir, AllowlistFile)
	if old, err := os.ReadFile(path); err == nil && string(old) == txt {
		return nil
	}
	return writeAtomic(path, []byte(txt))
}
