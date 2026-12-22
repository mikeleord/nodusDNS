// Package resolver manages the "Resolution" part: forwarders, full
// recursion, conditional forwarding, local names and local zones.
//
// It writes in <data_dir>/recursor/ the files read by the PowerDNS Recursor
// (forward.yml, nta.lua) and the "reload" file: a systemd .path unit
// sees it and makes the Recursor reload without restarting. Local names end up
// in <data_dir>/records.cdb, read by dnsdist.
package resolver

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"nodusdns/internal/cdb"
	"nodusdns/internal/filter"
	"nodusdns/internal/forwarder"
	"nodusdns/internal/store"
)

const (
	ModeForward   = "forward"   // forwards to public resolvers
	ModeRecursive = "recursive" // resolves by itself starting from the root servers
)

type Manager struct {
	st  *store.Store
	dir string // <data_dir>
	res *net.Resolver

	NSAddr        string                                        // nodusDNS IP, for the "ns" record of the local zones
	ForwarderPort int                                           // first local port for the DoQ forwarders
	DoHOut        string                                        // where dnsdist takes the queries for the DoH forwarders
	Probe         func(context.Context, forwarder.Server) error // tries a forwarder before using it
	TLSCheck      func() bool                                   // can the Recursor verify DoT certificates?
}

// New: recursorAddr (e.g. 127.0.0.1:5300) is used to resolve the aliases
// (CNAME) that point to external names.
func New(st *store.Store, dataDir, recursorAddr string) (*Manager, error) {
	if err := os.MkdirAll(filepath.Join(dataDir, "recursor", "inc"), 0o755); err != nil {
		return nil, err
	}
	r := &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, network, recursorAddr)
	}}
	return &Manager{st: st, dir: dataDir, res: r, ForwarderPort: forwarder.BasePort, DoHOut: DoHOutAddr, Probe: forwarder.Probe, TLSCheck: recursorChecksTLS}, nil
}

// Run renews every hour the aliases to external names (the IPs change).
func (m *Manager) Run(ctx context.Context) {
	t := time.NewTicker(time.Hour)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			// renews the aliases (single names and ALIAS records of the zones)
			if err := m.Apply(); err != nil {
				log.Printf("resolution: %v", err)
			}
		}
	}
}

// DNS64Prefix: standard NAT64 prefix (RFC 6052).
const DNS64Prefix = "64:ff9b::/96"

// DNS64: for IPv6-only networks with NAT64. Changing it restarts the Recursor.
func (m *Manager) DNS64() bool { return m.st.Setting("dns64", "0") == "1" }

func (m *Manager) SetDNS64(on bool) error {
	v := "0"
	if on {
		v = "1"
	}
	return m.st.SetSetting("dns64", v)
}

// Advanced: Recursor options for experts (Resolution › Advanced).
// Zero = Recursor default value.
type Advanced struct {
	QNameMin bool // QNAME minimization (RFC 9156)
	Timeout  int  // ms of wait for each server (network_timeout)
	MaxQPerQ int  // maximum outgoing queries for one question (max_qperq)
	MaxDepth int  // maximum recursion depth (max_recursion_depth)
	MaxTotal int  // maximum time for an answer, ms (max_total_msec)
}

// AdvancedDefault: the default values of Recursor 5.
var AdvancedDefault = Advanced{QNameMin: true, Timeout: 1500, MaxQPerQ: 50, MaxDepth: 16, MaxTotal: 7000}

// AdvancedLimits: minimum and maximum allowed.
var AdvancedLimits = map[string][2]int{
	"timeout": {200, 10000}, "max_qperq": {10, 500}, "max_depth": {8, 64}, "max_total": {1000, 30000},
}

var advancedNames = map[string]string{"timeout": "Wait per server", "max_qperq": "Outgoing queries per question",
	"max_depth": "Recursion depth", "max_total": "Maximum time for an answer"}

func (m *Manager) Advanced() Advanced {
	n := func(k string, def int) int {
		v, err := strconv.Atoi(m.st.Setting("rec_"+k, ""))
		if err != nil || v <= 0 {
			return def
		}
		return v
	}
	d := AdvancedDefault
	return Advanced{QNameMin: m.st.Setting("rec_qname_min", "1") == "1", Timeout: n("timeout", d.Timeout),
		MaxQPerQ: n("max_qperq", d.MaxQPerQ), MaxDepth: n("max_depth", d.MaxDepth), MaxTotal: n("max_total", d.MaxTotal)}
}

// SetAdvanced checks and saves; Apply is needed afterwards (it restarts the Recursor).
func (m *Manager) SetAdvanced(a Advanced) error {
	vals := map[string]int{"timeout": a.Timeout, "max_qperq": a.MaxQPerQ, "max_depth": a.MaxDepth, "max_total": a.MaxTotal}
	for k, v := range vals {
		l := AdvancedLimits[k]
		if v < l[0] || v > l[1] {
			return fmt.Errorf("%s: value out of range (from %d to %d)", advancedNames[k], l[0], l[1])
		}
	}
	if a.MaxTotal < a.Timeout {
		return errors.New("the maximum time for an answer must be at least the wait per server")
	}
	q := "0"
	if a.QNameMin {
		q = "1"
	}
	if err := m.st.SetSetting("rec_qname_min", q); err != nil {
		return err
	}
	for k, v := range vals {
		if err := m.st.SetSetting("rec_"+k, strconv.Itoa(v)); err != nil {
			return err
		}
	}
	return nil
}

// writeOptions: Recursor settings that need a restart
// (recursor-reload.sh does it when this file changes). Only the
// values different from the default are written.
func (m *Manager) writeOptions() error {
	a, d := m.Advanced(), AdvancedDefault
	var rec, out strings.Builder
	if m.DNS64() {
		rec.WriteString("  dns64_prefix: " + DNS64Prefix + "\n")
	}
	if !a.QNameMin {
		rec.WriteString("  qname_minimization: false\n")
	}
	if a.MaxDepth != d.MaxDepth {
		fmt.Fprintf(&rec, "  max_recursion_depth: %d\n", a.MaxDepth)
	}
	if a.MaxTotal != d.MaxTotal {
		fmt.Fprintf(&rec, "  max_total_msec: %d\n", a.MaxTotal)
	}
	if a.Timeout != d.Timeout {
		fmt.Fprintf(&out, "  network_timeout: %d\n", a.Timeout)
	}
	if a.MaxQPerQ != d.MaxQPerQ {
		fmt.Fprintf(&out, "  max_qperq: %d\n", a.MaxQPerQ)
	}
	b := "# generated by nodusDNS, do not edit\n"
	if rec.Len() > 0 {
		b += "recursor:\n" + rec.String()
	}
	if out.Len() > 0 {
		b += "outgoing:\n" + out.String()
	}
	return writeFile(filepath.Join(m.dir, "recursor", "inc", "options.yml"), []byte(b))
}

// WipeCache removes the given domains (with their
// subdomains) from the Recursor cache; "." empties all of it. recursor-reload.sh does it, started
// by nodusdns-recursor.path when the "reload" file changes.
func (m *Manager) WipeCache(names ...string) error {
	if len(names) == 0 {
		return errors.New("no domain")
	}
	return writeFile(filepath.Join(m.dir, "recursor", "reload"), []byte(strings.Join(names, "\n")+"\n"))
}

func (m *Manager) Mode() string { return m.st.Setting("resolve_mode", ModeForward) }

func (m *Manager) SetMode(mode string) error {
	if mode != ModeForward && mode != ModeRecursive {
		return fmt.Errorf("unknown mode %q", mode)
	}
	return m.st.SetSetting("resolve_mode", mode)
}

type fwdZone struct {
	Zone       string   `yaml:"zone"`
	Forwarders []string `yaml:"forwarders"`
	Recurse    bool     `yaml:"recurse"`
}

// Apply writes the files for Recursor and dnsdist and asks for the reload.
// wipe: zones to remove from the Recursor cache (e.g. changed zones).
func (m *Manager) Apply(wipe ...string) error {
	var zones []fwdZone
	var ups []store.Upstream
	if m.Mode() == ModeForward {
		all, err := m.st.Upstreams()
		if err != nil {
			return err
		}
		for _, u := range all {
			if u.Enabled {
				ups = append(ups, u)
			}
		}
		if len(ups) == 0 {
			return errors.New("forwarder mode with no active forwarder")
		}
	}
	fw, err := m.writeUpstreams(ups)
	if err != nil {
		return err
	}
	if len(fw) > 0 {
		zones = append(zones, fwdZone{Zone: ".", Forwarders: fw, Recurse: true})
	}

	conds, err := m.st.CondZones()
	if err != nil {
		return err
	}
	var nta strings.Builder
	nta.WriteString("-- generated by nodusDNS, do not edit\n")
	for _, c := range conds {
		a, err := ParseAddrs(c.Servers, store.ProtoPlain)
		if err != nil {
			return fmt.Errorf("%s: %w", c.Zone, err)
		}
		zones = append(zones, fwdZone{Zone: c.Zone, Forwarders: a, Recurse: true})
		if c.NoDNSSEC {
			fmt.Fprintf(&nta, "addNTA(%q, \"nodusDNS\")\n", c.Zone)
		}
	}

	b, err := yaml.Marshal(zones)
	if err != nil {
		return err
	}
	if len(zones) == 0 {
		b = []byte("[]\n")
	}
	rdir := filepath.Join(m.dir, "recursor")
	if err := writeFile(filepath.Join(rdir, "forward.yml"), b); err != nil {
		return err
	}
	if err := m.writeRecords(); err != nil {
		return err
	}
	local, err := m.writeZones()
	if err != nil {
		return err
	}
	for _, z := range local {
		for _, c := range conds {
			if c.Zone == z {
				return fmt.Errorf("%s is both a local zone and a conditional forward", z)
			}
		}
		// private zone: no DNSSEC validation (e.g. under the .int TLD)
		fmt.Fprintf(&nta, "addNTA(%q, \"nodusDNS local zone\")\n", z)
	}
	if err := writeFile(filepath.Join(rdir, "nta.lua"), []byte(nta.String())); err != nil {
		return err
	}
	if err := m.writePrivate(conds, local); err != nil {
		return err
	}
	if err := m.writeExternal(); err != nil {
		return err
	}
	if err := m.writeOptions(); err != nil {
		return err
	}
	// the content of "reload" is the zones to empty in the cache
	return writeFile(filepath.Join(rdir, "reload"), []byte(strings.Join(wipe, "\n")+"\n"))
}

// ---- local names ----

var RecordTypes = []string{"A", "AAAA", "CNAME"}

// CheckRecord validates a local record and normalises it.
func CheckRecord(name, typ, value string) (string, string, string, error) {
	n, ok := filter.NormDomain(name)
	if !ok {
		// names without a dot are allowed too (e.g. "nas")
		n = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(name), "."))
		if _, ok := filter.NormDomain(n + ".x"); !ok {
			return "", "", "", fmt.Errorf("invalid name: %q", name)
		}
	}
	typ = strings.ToUpper(strings.TrimSpace(typ))
	value = strings.TrimSpace(value)
	switch typ {
	case "A", "AAAA":
		ip, err := netip.ParseAddr(value)
		if err != nil || (typ == "A") != ip.Is4() {
			return "", "", "", fmt.Errorf("invalid %s address: %q", typ, value)
		}
		value = ip.String()
	case "CNAME":
		v, ok := filter.NormDomain(value)
		if !ok {
			return "", "", "", fmt.Errorf("invalid CNAME target: %q", value)
		}
		value = v
	default:
		return "", "", "", fmt.Errorf("unsupported type: %q", typ)
	}
	return n, typ, value, nil
}

// records.cdb: key = name, value = "A=ip,ip;AAAA=ip".
// A CNAME becomes a "flattened" alias: the answer is directly the
// IPs of the target (local, or resolved by the Recursor). So every
// device gets the address at once, as AdGuard Home does.
func (m *Manager) writeRecords() error {
	recs, err := m.st.LocalRecords()
	if err != nil {
		return err
	}
	byName := map[string]map[string][]string{}
	for _, r := range recs {
		if byName[r.Name] == nil {
			byName[r.Name] = map[string][]string{}
		}
		byName[r.Name][r.Type] = append(byName[r.Name][r.Type], r.Value)
	}
	for _, types := range byName {
		cn := types["CNAME"]
		if len(cn) == 0 || len(types["A"])+len(types["AAAA"]) > 0 {
			continue
		}
		a, aaaa := m.follow(cn[0], byName, 0)
		types["A"], types["AAAA"] = a, aaaa
	}
	names := make([]string, 0, len(byName))
	for n := range byName {
		names = append(names, n)
	}
	sort.Strings(names)
	vals := make([][]byte, len(names))
	for i, n := range names {
		var parts []string
		for _, t := range []string{"A", "AAAA"} {
			if v := byName[n][t]; len(v) > 0 {
				parts = append(parts, t+"="+strings.Join(v, ","))
			}
		}
		vals[i] = []byte(strings.Join(parts, ";"))
	}
	return cdb.WriteFileValues(filepath.Join(m.dir, "records.cdb"), names, vals)
}

// follow follows an alias: first among the local names, then asking the Recursor.
func (m *Manager) follow(target string, local map[string]map[string][]string, depth int) (a, aaaa []string) {
	if t, ok := local[target]; ok && depth < 5 {
		if len(t["A"])+len(t["AAAA"]) > 0 {
			return t["A"], t["AAAA"]
		}
		if len(t["CNAME"]) > 0 {
			return m.follow(t["CNAME"][0], local, depth+1)
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	ips, err := m.res.LookupNetIP(ctx, "ip", target)
	if err != nil {
		log.Printf("local names: alias to %s: %v", target, err)
		return nil, nil
	}
	for _, ip := range ips {
		ip = ip.Unmap()
		if ip.Is4() {
			a = append(a, ip.String())
		} else {
			aaaa = append(aaaa, ip.String())
		}
	}
	return a, aaaa
}

// private.cdb: domains that may answer with home IPs without
// triggering anti-rebinding (local zones, conditional forwarding, single names).
func (m *Manager) writePrivate(conds []store.CondZone, local []string) error {
	set := map[string]bool{}
	for _, c := range conds {
		set[c.Zone] = true
	}
	for _, z := range local {
		set[z] = true
	}
	recs, err := m.st.LocalRecords()
	if err != nil {
		return err
	}
	for _, r := range recs {
		set[r.Name] = true
	}
	keys := make([]string, 0, len(set))
	for k := range set {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return cdb.WriteFile(filepath.Join(m.dir, "private.cdb"), keys, []byte("1"))
}

// LookupName: the reverse name (PTR) of a home address, "" if none.
// Public addresses are not asked: the question would go out to the Internet.
func (m *Manager) LookupName(ctx context.Context, ip string) string {
	a, err := netip.ParseAddr(ip)
	if err != nil || !a.IsPrivate() {
		return ""
	}
	names, err := m.res.LookupAddr(ctx, ip)
	if err != nil || len(names) == 0 {
		return ""
	}
	return strings.TrimSuffix(names[0], ".")
}

// LookupIPs resolves a name with the Recursor (A and AAAA).
func (m *Manager) LookupIPs(ctx context.Context, name string) ([]string, error) {
	ips, err := m.res.LookupNetIP(ctx, "ip", name)
	if err != nil {
		return nil, err
	}
	out := make([]string, 0, len(ips))
	for _, ip := range ips {
		out = append(out, ip.Unmap().String())
	}
	return out, nil
}

func writeFile(path string, b []byte) error {
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}
