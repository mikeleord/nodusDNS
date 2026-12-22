package resolver

// Forwarder: plain and DoT are used directly by the Recursor, DoH goes through
// dnsdist (ndDoHOut in dnsdist-nodusdns.lua) and DoQ, which neither can do,
// through the local service nodusdns-forwarder (package forwarder).

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"gopkg.in/yaml.v3"

	"nodusdns/internal/filter"
	"nodusdns/internal/forwarder"
	"nodusdns/internal/store"
)

var (
	dotDoH    = []string{store.ProtoDoT, store.ProtoDoH}
	dotDoHDoQ = []string{store.ProtoDoT, store.ProtoDoH, store.ProtoDoQ}
)

// Presets: ready-made public resolvers, with the protocols tested one by one.
var Presets = []store.Upstream{
	{Name: "Quad9", Addrs: "9.9.9.9 149.112.112.112", Host: "dns.quad9.net", Protos: dotDoHDoQ, Descr: "Switzerland, non-profit, blocks malware.", Default: true},
	{Name: "DNS4EU (unfiltered)", Addrs: "86.54.11.100 86.54.11.200", Host: "unfiltered.joindns4.eu", Protos: dotDoH, Descr: "European Union project."},
	{Name: "DNS4EU (protective)", Addrs: "86.54.11.1 86.54.11.201", Host: "protective.joindns4.eu", Protos: dotDoH, Descr: "EU, blocks malware and phishing."},
	{Name: "Mullvad", Addrs: "194.242.2.2", Host: "dns.mullvad.net", Protos: dotDoH, Descr: "Sweden, privacy-focused."},
	{Name: "Cloudflare", Addrs: "1.1.1.1 1.0.0.1", Host: "cloudflare-dns.com", Protos: dotDoH, Descr: "USA, very fast."},
	{Name: "AdGuard (unfiltered)", Addrs: "94.140.14.140 94.140.14.141", Host: "unfiltered.adguard-dns.com", Protos: dotDoHDoQ, Descr: "Cyprus."},
}

func init() {
	for i := range Presets {
		Presets[i].Proto, Presets[i].Path = store.ProtoDoT, "/dns-query"
	}
}

// Protos: the protocols that can be chosen for a forwarder.
func Protos(u store.Upstream) []string {
	if u.Builtin {
		for _, p := range Presets {
			if p.Name == u.Name {
				return append([]string{store.ProtoPlain}, p.Protos...)
			}
		}
	}
	if u.Host == "" {
		return []string{store.ProtoPlain, store.ProtoDoT}
	}
	return append([]string{store.ProtoPlain}, dotDoHDoQ...)
}

// defaultPort: the standard port of a protocol.
func defaultPort(proto string) uint16 {
	switch proto {
	case store.ProtoDoT, store.ProtoDoQ:
		return 853
	case store.ProtoDoH:
		return 443
	}
	return 53
}

// ParseAddrs validates a list of addresses (IP or IP:port, separated by
// spaces or commas) and returns them with the port, the standard one of proto
// if missing.
func ParseAddrs(s, proto string) ([]string, error) {
	var out []string
	for _, f := range strings.FieldsFunc(s, func(c rune) bool { return c == ' ' || c == ',' || c == '\n' || c == '\r' || c == '\t' || c == ';' }) {
		if ap, err := netip.ParseAddrPort(f); err == nil {
			out = append(out, ap.String())
			continue
		}
		ip, err := netip.ParseAddr(f)
		if err != nil {
			return nil, fmt.Errorf("invalid address: %q", f)
		}
		out = append(out, netip.AddrPortFrom(ip, defaultPort(proto)).String())
	}
	if len(out) == 0 {
		return nil, errors.New("no address")
	}
	return out, nil
}

// CheckUpstream checks a forwarder before saving it.
func CheckUpstream(u store.Upstream) error {
	addrs, err := ParseAddrs(u.Addrs, u.Proto)
	if err != nil {
		return err
	}
	if !slices.Contains([]string{store.ProtoPlain, store.ProtoDoT, store.ProtoDoH, store.ProtoDoQ}, u.Proto) {
		return errors.New("unknown protocol")
	}
	if u.Host == "" && (u.Proto == store.ProtoDoH || u.Proto == store.ProtoDoQ) {
		return errors.New("DoH and DoQ need the server name, e.g. dns.quad9.net")
	}
	// the Recursor uses DoT on 853 and only there (dot_to_port_853)
	for _, a := range addrs {
		std := strings.HasSuffix(a, ":853")
		if u.Proto == store.ProtoDoT && !std {
			return fmt.Errorf("%s: DoT to forwarders works only on port 853", a)
		}
		if u.Proto == store.ProtoPlain && std {
			return fmt.Errorf("%s: port 853 is the DoT port", a)
		}
	}
	return nil
}

// Try really tries an encrypted forwarder: a wrong TLS name would stop
// resolution for the whole network.
func (m *Manager) Try(ctx context.Context, u store.Upstream) error {
	if u.Proto == store.ProtoPlain || m.Probe == nil {
		return nil
	}
	addrs, err := ParseAddrs(u.Addrs, u.Proto)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	return m.Probe(ctx, forwarder.Server{Name: u.Name, Proto: u.Proto, Addrs: addrs, Host: u.Host, Path: u.Path})
}

type outTLS struct {
	Name     string   `yaml:"name"`
	Subnets  []string `yaml:"subnets"`
	Validate bool     `yaml:"validate_certificate"`
	Subject  string   `yaml:"subject_name"`
}

// DoHOutFile: the DoH forwarders for dnsdist, in <data_dir>: one "IP:port name path"
// line per address. Empty without DoH forwarders.
const DoHOutFile = "doh_out.txt"

// DoHOutAddr: where dnsdist takes the queries of the Recursor for them.
const DoHOutAddr = "127.0.0.1:5309"

// writeUpstreams writes doh_out.txt (DoH forwarders), forwarder.json (DoQ forwarders)
// and inc/upstream.yml (certificates of the DoT forwarders); returns the addresses for
// the Recursor. All the DoH forwarders are behind one address: dnsdist picks among them.
func (m *Manager) writeUpstreams(ups []store.Upstream) ([]string, error) {
	var fw []string
	var local []forwarder.Server
	var doh strings.Builder
	var tls []outTLS
	for _, u := range ups {
		addrs, err := ParseAddrs(u.Addrs, u.Proto)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", u.Name, err)
		}
		switch u.Proto {
		case store.ProtoDoH:
			if doh.Len() == 0 {
				fw = append(fw, m.DoHOut)
			}
			for _, a := range addrs {
				fmt.Fprintf(&doh, "%s %s %s\n", a, u.Host, u.Path)
			}
			continue
		case store.ProtoDoQ:
			if len(local) == forwarder.MaxServers {
				return nil, fmt.Errorf("at most %d DoQ forwarders on", forwarder.MaxServers)
			}
			a := "127.0.0.1:" + strconv.Itoa(m.ForwarderPort+len(local))
			local = append(local, forwarder.Server{Listen: a, Name: u.Name, Proto: u.Proto, Addrs: addrs, Host: u.Host, Path: u.Path})
			fw = append(fw, a)
			continue
		case store.ProtoDoT:
			if u.Host != "" {
				t := outTLS{Name: u.Name, Validate: true, Subject: u.Host}
				for _, a := range addrs {
					if ap, err := netip.ParseAddrPort(a); err == nil {
						t.Subnets = append(t.Subnets, netip.PrefixFrom(ap.Addr(), ap.Addr().BitLen()).String())
					}
				}
				tls = append(tls, t)
			}
		}
		fw = append(fw, addrs...)
	}

	// before forward.yml: when the Recursor sends the first query, dnsdist knows the servers
	if err := writeChanged(filepath.Join(m.dir, DoHOutFile), []byte(doh.String())); err != nil {
		return nil, err
	}
	path := filepath.Join(m.dir, "recursor", forwarder.FileName)
	if len(local) == 0 {
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return nil, err
		}
	} else {
		b, err := json.MarshalIndent(local, "", " ")
		if err != nil {
			return nil, err
		}
		if err := writeChanged(path, append(b, '\n')); err != nil {
			return nil, err
		}
	}

	b := []byte("# generated by nodusDNS, do not edit\n")
	if len(tls) > 0 && m.TLSCheck() {
		y, err := yaml.Marshal(map[string]any{"outgoing": map[string]any{"tls_configurations": tls}})
		if err != nil {
			return nil, err
		}
		b = append(b, y...)
	}
	return fw, writeFile(filepath.Join(m.dir, "recursor", "inc", "upstream.yml"), b)
}

// DoHForwarders: how many addresses of DoH forwarders are in use.
func DoHForwarders(dataDir string) int {
	b, _ := os.ReadFile(filepath.Join(dataDir, DoHOutFile))
	return strings.Count(string(b), "\n")
}

// LocalForwarders: the DoQ forwarders in use, for the health check.
func LocalForwarders(dataDir string) []forwarder.Server {
	var out []forwarder.Server
	if b, err := os.ReadFile(filepath.Join(dataDir, "recursor", forwarder.FileName)); err == nil {
		json.Unmarshal(b, &out)
	}
	return out
}

// writeChanged does not rewrite an identical file: the connections stay open.
func writeChanged(path string, b []byte) error {
	if old, err := os.ReadFile(path); err == nil && string(old) == string(b) {
		return nil
	}
	return writeFile(path, b)
}

var recVersion = regexp.MustCompile(`Recursor (\d+)\.(\d+)`)

// recursorChecksTLS: outgoing.tls_configurations exists since Recursor 5.4. With an
// older one the entry would make the whole configuration be refused.
var recursorChecksTLS = sync.OnceValue(func() bool {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	bin := "pdns_recursor"
	if _, err := exec.LookPath(bin); err != nil {
		bin = "/usr/sbin/pdns_recursor"
	}
	out, _ := exec.CommandContext(ctx, bin, "--version").CombinedOutput()
	return tlsCapable(string(out))
})

func tlsCapable(version string) bool {
	v := recVersion.FindStringSubmatch(version)
	if v == nil {
		return false
	}
	major, _ := strconv.Atoi(v[1])
	minor, _ := strconv.Atoi(v[2])
	return major > 5 || major == 5 && minor >= 4
}

// SplitServer reads the server of a forwarder: a name (dns.quad9.net) or a
// full address (https://dns.quad9.net/dns-query, tls://…, quic://…),
// which also decides the protocol. port is empty if missing.
func SplitServer(s, proto string) (host, path, port, p string, err error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return "", "", "", proto, nil
	}
	if !strings.Contains(s, "://") {
		s = "x://" + s
	}
	u, err := url.Parse(s)
	if err != nil {
		return "", "", "", "", fmt.Errorf("invalid server: %q", s)
	}
	switch u.Scheme {
	case "x":
	case "https", "h3":
		proto = store.ProtoDoH
	case "tls":
		proto = store.ProtoDoT
	case "quic", "doq":
		proto = store.ProtoDoQ
	default:
		return "", "", "", "", fmt.Errorf("invalid server: %q (use https://, tls:// or quic://)", s)
	}
	host, ok := filter.NormDomain(u.Hostname())
	if !ok {
		return "", "", "", "", fmt.Errorf("invalid server name: %q", u.Hostname())
	}
	if proto == store.ProtoDoH {
		if path = u.EscapedPath(); path == "" || path == "/" {
			path = "/dns-query"
		}
	}
	return host, path, u.Port(), proto, nil
}

var technitiumRe = regexp.MustCompile(`([A-Za-z0-9][^\s()]*)\s*\(\s*([^()\s]+)\s*\)`)

// ParseForwarderList reads lines in the Technitium format, for example
// "cloudflare-dns.com (1.1.1.1:853)", "dns.quad9.net ([2620:fe::fe]:853)" or
// "https://dns.quad9.net/dns-query (9.9.9.9)", and groups them by server,
// in the order they appear. Without https:// or quic:// the protocol is given by
// the port: all on 853 = DoT, otherwise proto. ok = false if the text
// is not in that format (then it is a plain list of IPs).
func ParseForwarderList(text, proto string) (ups []store.Upstream, ok bool, err error) {
	rows := technitiumRe.FindAllStringSubmatch(text, -1)
	if len(rows) == 0 {
		return nil, false, nil
	}
	if rest := strings.TrimSpace(technitiumRe.ReplaceAllString(text, "")); rest != "" {
		return nil, true, fmt.Errorf("unrecognised line: %q", rest)
	}
	idx := map[string]int{}
	explicit := map[int]bool{}
	for _, x := range rows {
		host, path, port, p, err := SplitServer(x[1], "")
		if err != nil {
			return nil, true, err
		}
		addr := x[2]
		if ip, err := netip.ParseAddr(addr); err == nil && port != "" {
			addr = netip.AddrPortFrom(ip, mustPort(port)).String()
		}
		if _, err := ParseAddrs(addr, store.ProtoPlain); err != nil {
			return nil, true, err
		}
		key := p + "|" + host + path
		i, seen := idx[key]
		if !seen {
			i = len(ups)
			idx[key], explicit[i] = i, p != ""
			ups = append(ups, store.Upstream{Name: host, Host: host, Path: path, Proto: p})
		}
		ups[i].Addrs = strings.TrimSpace(ups[i].Addrs + " " + addr)
	}
	for i := range ups {
		if explicit[i] {
			continue
		}
		f := strings.Fields(ups[i].Addrs)
		ups[i].Proto = proto
		if !slices.ContainsFunc(f, func(a string) bool { return !strings.HasSuffix(a, ":853") }) {
			if proto != store.ProtoDoQ {
				ups[i].Proto = store.ProtoDoT
			}
		} else if slices.ContainsFunc(f, func(a string) bool { return strings.HasSuffix(a, ":53") }) {
			ups[i].Proto = store.ProtoPlain
		}
		if ups[i].Proto == store.ProtoDoH {
			ups[i].Path = "/dns-query"
		}
	}
	return ups, true, nil
}

func mustPort(s string) uint16 {
	n, _ := strconv.ParseUint(s, 10, 16)
	return uint16(n)
}
