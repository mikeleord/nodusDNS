package resolver

// Local zones: a DNS panel like the registrars' one. Each zone
// becomes a BIND-format file in <data_dir>/recursor/zones/ and an
// entry in <data_dir>/recursor/inc/zones.yml (auth_zones of the Recursor,
// read from include_dir). "rec_control reload-zones" reloads them without
// restarting.

import (
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"

	"nodusdns/internal/store"
)

// ZoneTypes: record types handled, with a hint for the form.
var ZoneTypes = []struct{ Type, Help string }{
	{"A", "IPv4 address, e.g. 10.0.0.2"},
	{"AAAA", "IPv6 address, e.g. fd00::2"},
	{"CNAME", "Alias to another name, e.g. nas or www.example.com"},
	{"MX", "Mail server, with priority"},
	{"TXT", "Free text, e.g. v=spf1 -all"},
	{"SRV", "Service: priority, weight, port and target"},
	{"CAA", "Certificate authority, e.g. issue letsencrypt.org"},
	{"PTR", "Name for an address (reverse zones in-addr.arpa)"},
	{"ALIAS", "Like an alias, but also allowed at the root (@): answers with the target's IPs"},
	{"HTTPS", "Connection parameters for browsers, e.g. . alpn=h2,h3"},
	{"SVCB", "Service parameters, e.g. nas port=8443"},
	{"TLSA", "Certificate for DANE: usage selector type hash"},
	{"SSHFP", "SSH key fingerprint: algorithm type hash"},
	{"URI", "Web address of a service, with priority and weight"},
}

func validType(t string) bool {
	for _, z := range ZoneTypes {
		if z.Type == t {
			return true
		}
	}
	return false
}

func validLabel(l string, under bool) bool {
	if l == "" || len(l) > 63 || l[0] == '-' || l[len(l)-1] == '-' {
		return false
	}
	for _, c := range l {
		switch {
		case c >= 'a' && c <= 'z', c >= '0' && c <= '9', c == '-':
		case c == '_' && under:
		default:
			return false
		}
	}
	return true
}

// CheckZoneName validates the name of a zone (zones with
// one label are allowed, e.g. "home", and reverse zones, e.g. 1.168.192.in-addr.arpa).
func CheckZoneName(s string) (string, error) {
	z := strings.ToLower(strings.Trim(strings.TrimSpace(s), "."))
	if z == "" || len(z) > 200 {
		return "", fmt.Errorf("invalid zone name: %q", s)
	}
	for _, l := range strings.Split(z, ".") {
		if !validLabel(l, false) {
			return "", fmt.Errorf("invalid zone name: %q", s)
		}
	}
	return z, nil
}

// normHost: "@" for the zone root, otherwise the relative name.
// It also accepts the full name (nas.home) and the wildcard "*".
func normHost(zone, h string) (string, error) {
	h = strings.ToLower(strings.TrimSpace(h))
	h = strings.TrimSuffix(h, ".")
	if h == "" || h == "@" || h == zone {
		return "@", nil
	}
	h = strings.TrimSuffix(h, "."+zone)
	for i, l := range strings.Split(h, ".") {
		if l == "*" && i == 0 {
			continue
		}
		if !validLabel(l, true) {
			return "", fmt.Errorf("invalid name: %q", h)
		}
	}
	return h, nil
}

// normTarget: target of CNAME/MX/SRV/PTR. Without a dot it is a name
// of the zone (e.g. "nas" → nas.home), "@" is the zone itself.
func normTarget(zone, t string) (string, error) {
	t = strings.ToLower(strings.TrimSpace(t))
	if t == "@" {
		return zone, nil
	}
	if t == "." { // MX/SRV "no service"
		return ".", nil
	}
	abs := strings.HasSuffix(t, ".")
	t = strings.TrimSuffix(t, ".")
	if !abs && !strings.Contains(t, ".") {
		t += "." + zone
	}
	if t == "" || len(t) > 253 {
		return "", fmt.Errorf("invalid target: %q", t)
	}
	for _, l := range strings.Split(t, ".") {
		if !validLabel(l, true) {
			return "", fmt.Errorf("invalid target: %q", t)
		}
	}
	return t, nil
}

// svcParam: key=value of HTTPS/SVCB records (or key alone, e.g. no-default-alpn).
func svcParam(kv string) bool {
	k, v, _ := strings.Cut(kv, "=")
	if !validLabel(k, false) {
		return false
	}
	for _, c := range v {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.ContainsRune(",.:-_/+=", c)) {
			return false
		}
	}
	return true
}

func u16(v int, what string) error {
	if v < 0 || v > 65535 {
		return fmt.Errorf("%s out of range: %d", what, v)
	}
	return nil
}

// CheckZoneRecord validates and normalises a record. others: the other records
// of the zone, for the checks on aliases.
func CheckZoneRecord(r store.ZoneRecord, others []store.ZoneRecord) (store.ZoneRecord, error) {
	var err error
	if r.Host, err = normHost(r.Zone, r.Host); err != nil {
		return r, err
	}
	r.Type = strings.ToUpper(strings.TrimSpace(r.Type))
	if !validType(r.Type) {
		return r, fmt.Errorf("unsupported type: %q", r.Type)
	}
	r.Value = strings.TrimSpace(r.Value)
	if r.Value == "" {
		return r, errors.New("the value is missing")
	}
	if r.TTL != 0 && (r.TTL < 30 || r.TTL > 604800) {
		return r, errors.New("TTL between 30 seconds and 7 days (empty = the zone's TTL)")
	}
	switch r.Type {
	case "MX", "SRV", "CAA", "HTTPS", "SVCB", "URI":
	default:
		r.Prio = 0
	}
	if r.Type != "SRV" && r.Type != "URI" {
		r.Weight = 0
	}
	if r.Type != "SRV" {
		r.Port = 0
	}
	switch r.Type {
	case "A", "AAAA":
		ip, err := netip.ParseAddr(r.Value)
		if err != nil || (r.Type == "A") != ip.Is4() {
			return r, fmt.Errorf("invalid %s address: %q", r.Type, r.Value)
		}
		r.Value = ip.String()
	case "CNAME", "PTR", "ALIAS":
		if r.Value, err = normTarget(r.Zone, r.Value); err != nil || r.Value == "." {
			return r, fmt.Errorf("invalid target")
		}
	case "HTTPS", "SVCB":
		if err := u16(r.Prio, "priority"); err != nil {
			return r, err
		}
		f := strings.Fields(r.Value)
		t, err := normTarget(r.Zone, f[0])
		if err != nil {
			return r, err
		}
		for _, kv := range f[1:] {
			if !svcParam(kv) {
				return r, fmt.Errorf("invalid parameter: %q (e.g. alpn=h2,h3 port=8443 ipv4hint=10.0.0.2)", kv)
			}
		}
		if r.Prio == 0 && len(f) > 1 {
			return r, errors.New("with priority 0 (alias mode) no parameters are allowed")
		}
		r.Value = strings.Join(append([]string{t}, f[1:]...), " ")
	case "TLSA", "SSHFP":
		f := strings.Fields(r.Value)
		lim := []int{3, 1, 2} // TLSA: usage, selector, type
		if r.Type == "SSHFP" {
			lim = []int{6, 2} // algorithm, type
		}
		if len(f) != len(lim)+1 {
			return r, fmt.Errorf("%s: enter %d numbers and the hash, e.g. %s", r.Type, len(lim), map[string]string{"TLSA": "3 1 1 ab12…", "SSHFP": "4 2 ab12…"}[r.Type])
		}
		for i, l := range lim {
			n, err := strconv.Atoi(f[i])
			if err != nil || n < 0 || n > l {
				return r, fmt.Errorf("%s: invalid value %q", r.Type, f[i])
			}
		}
		h := strings.ToLower(f[len(lim)])
		if _, err := hex.DecodeString(h); err != nil || len(h) < 2 {
			return r, fmt.Errorf("%s: the hash must be hexadecimal", r.Type)
		}
		// hash length by type (SHA-1 20 bytes, SHA-256 32, SHA-512 64)
		mt, _ := strconv.Atoi(f[len(lim)-1])
		want := map[string]map[int]int{"TLSA": {1: 32, 2: 64}, "SSHFP": {1: 20, 2: 32}}[r.Type][mt]
		if want > 0 && len(h) != want*2 {
			return r, fmt.Errorf("%s: the hash must have %d hexadecimal characters, it has %d", r.Type, want*2, len(h))
		}
		f[len(lim)] = h
		r.Value = strings.Join(f, " ")
	case "URI":
		for _, x := range []int{r.Prio, r.Weight} {
			if err := u16(x, "priority/weight"); err != nil {
				return r, err
			}
		}
		u, err := url.Parse(r.Value)
		if err != nil || u.Scheme == "" || strings.ContainsAny(r.Value, "\" \\") {
			return r, errors.New("invalid URI, e.g. https://nas.home/")
		}
	case "MX":
		if r.Value, err = normTarget(r.Zone, r.Value); err != nil {
			return r, err
		}
		if err := u16(r.Prio, "priority"); err != nil {
			return r, err
		}
	case "SRV":
		if r.Value, err = normTarget(r.Zone, r.Value); err != nil {
			return r, err
		}
		for _, x := range []struct {
			v int
			n string
		}{{r.Prio, "priority"}, {r.Weight, "weight"}, {r.Port, "port"}} {
			if err := u16(x.v, x.n); err != nil {
				return r, err
			}
		}
	case "TXT":
		if len(r.Value) > 4000 {
			return r, errors.New("text too long")
		}
		for _, c := range r.Value {
			if c < 32 || c == 127 {
				return r, errors.New("the text contains characters that are not allowed")
			}
		}
	case "CAA":
		tag, val, _ := strings.Cut(r.Value, " ")
		tag = strings.ToLower(tag)
		val = strings.Trim(strings.TrimSpace(val), `"`)
		if tag != "issue" && tag != "issuewild" && tag != "iodef" || strings.ContainsAny(val, "\"\\") {
			return r, errors.New(`CAA: write "issue letsencrypt.org", "issuewild ..." or "iodef mailto:..."`)
		}
		for _, c := range val {
			if c < 32 || c > 126 {
				return r, errors.New("the text contains characters that are not allowed")
			}
		}
		if r.Prio != 0 && r.Prio != 128 {
			return r, errors.New("CAA: flag 0 or 128")
		}
		r.Value = tag + " " + val
	}
	// alias rules: no CNAME on the root, and a name with CNAME
	// cannot have other records
	if r.Type == "CNAME" && r.Host == "@" {
		return r, errors.New("the zone root (@) cannot be a CNAME: use ALIAS")
	}
	addr := func(t string) bool { return t == "A" || t == "AAAA" || t == "ALIAS" }
	for _, o := range others {
		if o.ID == r.ID || o.Host != r.Host {
			continue
		}
		if r.Type == "CNAME" || o.Type == "CNAME" {
			return r, fmt.Errorf("%s already has other records: an alias (CNAME) must be the only record of the name", r.Host)
		}
		if (r.Type == "ALIAS" || o.Type == "ALIAS") && addr(r.Type) && addr(o.Type) {
			return r, fmt.Errorf("%s: an ALIAS cannot be together with other A, AAAA or ALIAS records", r.Host)
		}
	}
	return r, nil
}

// RData: the record data as it appears in the zone file.
func RData(r store.ZoneRecord) string {
	fq := func(n string) string {
		if n == "." {
			return "."
		}
		return n + "."
	}
	switch r.Type {
	case "CNAME", "PTR":
		return fq(r.Value)
	case "MX":
		return fmt.Sprintf("%d %s", r.Prio, fq(r.Value))
	case "SRV":
		return fmt.Sprintf("%d %d %d %s", r.Prio, r.Weight, r.Port, fq(r.Value))
	case "CAA":
		tag, val, _ := strings.Cut(r.Value, " ")
		return fmt.Sprintf("%d %s %q", r.Prio, tag, val)
	case "HTTPS", "SVCB":
		t, params, _ := strings.Cut(r.Value, " ")
		return strings.TrimSpace(fmt.Sprintf("%d %s %s", r.Prio, fq(t), params))
	case "URI":
		return fmt.Sprintf("%d %d %q", r.Prio, r.Weight, r.Value)
	case "TXT":
		var parts []string
		v := r.Value
		for len(v) > 0 {
			n := min(len(v), 255)
			// do not split a UTF-8 character
			for n < len(v) && n > 0 && v[n]&0xC0 == 0x80 {
				n--
			}
			c := strings.ReplaceAll(strings.ReplaceAll(v[:n], `\`, `\\`), `"`, `\"`)
			parts = append(parts, `"`+c+`"`)
			v = v[n:]
		}
		return strings.Join(parts, " ")
	}
	return r.Value
}

// ZoneFile generates the BIND zone file. nsAddr: nodusDNS IP, used for
// the "ns" name if the user did not define it. alias resolves an ALIAS into the
// addresses of the target (nil = preview only).
func ZoneFile(z store.Zone, recs []store.ZoneRecord, nsAddr string, alias func(string) (a, aaaa []string)) string {
	var b strings.Builder
	fmt.Fprintf(&b, "; generated by nodusDNS, do not edit\n$ORIGIN %s.\n$TTL %d\n", z.Name, z.TTL)
	fmt.Fprintf(&b, "@ IN SOA ns.%s. hostmaster.%s. %d 3600 600 86400 %d\n", z.Name, z.Name, z.Serial, min(z.TTL, 300))
	fmt.Fprintf(&b, "@ IN NS ns.%s.\n", z.Name)
	hasNS := false
	for _, r := range recs {
		if r.Host == "ns" && !r.Disabled {
			hasNS = true
		}
	}
	if !hasNS {
		if ip, err := netip.ParseAddr(nsAddr); err == nil {
			t := "A"
			if ip.Is6() {
				t = "AAAA"
			}
			fmt.Fprintf(&b, "ns IN %s %s\n", t, ip)
		}
	}
	for _, r := range recs {
		ttl := ""
		if r.TTL > 0 {
			ttl = strconv.Itoa(r.TTL) + " "
		}
		pre := ""
		if r.Disabled {
			pre = "; disabled: "
		}
		if r.Type == "ALIAS" {
			fmt.Fprintf(&b, "; %s ALIAS %s\n", r.Host, r.Value)
			if alias == nil || r.Disabled {
				continue
			}
			a, aaaa := alias(r.Value)
			for _, ip := range a {
				fmt.Fprintf(&b, "%s %sIN A %s\n", r.Host, ttl, ip)
			}
			for _, ip := range aaaa {
				fmt.Fprintf(&b, "%s %sIN AAAA %s\n", r.Host, ttl, ip)
			}
			continue
		}
		fmt.Fprintf(&b, "%s%s %sIN %s %s\n", pre, r.Host, ttl, r.Type, RData(r))
	}
	return b.String()
}

type authZone struct {
	Zone string `yaml:"zone"`
	File string `yaml:"file"`
}

// writeZones writes the zone files and the list for the Recursor; removes the
// files of deleted zones.
func (m *Manager) writeZones() ([]string, error) {
	zones, err := m.st.Zones()
	if err != nil {
		return nil, err
	}
	recs, err := m.st.ZoneRecords("")
	if err != nil {
		return nil, err
	}
	byZone := map[string][]store.ZoneRecord{}
	for _, r := range recs {
		byZone[r.Zone] = append(byZone[r.Zone], r)
	}
	zdir := filepath.Join(m.dir, "recursor", "zones")
	idir := filepath.Join(m.dir, "recursor", "inc")
	for _, d := range []string{zdir, idir} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			return nil, err
		}
	}
	keep := map[string]bool{}
	list := []authZone{}
	var names []string
	for _, z := range zones {
		f := filepath.Join(zdir, z.Name+".zone")
		alias := func(t string) ([]string, []string) { return m.follow(t, nil, 0) }
		if err := writeFile(f, []byte(ZoneFile(z, byZone[z.Name], m.NSAddr, alias))); err != nil {
			return nil, err
		}
		keep[z.Name+".zone"] = true
		list = append(list, authZone{Zone: z.Name, File: f})
		names = append(names, z.Name)
	}
	old, _ := os.ReadDir(zdir)
	for _, e := range old {
		if !keep[e.Name()] {
			os.Remove(filepath.Join(zdir, e.Name()))
		}
	}
	b, err := yaml.Marshal(map[string]any{"recursor": map[string]any{"auth_zones": list}})
	if err != nil {
		return nil, err
	}
	return names, writeFile(filepath.Join(idir, "zones.yml"), append([]byte("# generated by nodusDNS, do not edit\n"), b...))
}
