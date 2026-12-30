package resolver

// Import and export of the local zones: BIND zone files, hosts
// files and CSV. Here the file is read and the records are checked; saving them
// is up to the panel.

import (
	"encoding/csv"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/miekg/dns"

	"nodusdns/internal/store"
)

// Zone file formats.
const (
	FmtBIND  = "bind"
	FmtHosts = "hosts"
	FmtCSV   = "csv"
)

// MaxImport: records at most in a file.
const MaxImport = 5000

var errTooMany = fmt.Errorf("too many records: at most %d per file", MaxImport)

// Imported: the content of a file, still to be checked.
type Imported struct {
	Zones   []ImportedZone
	Singles []store.LocalRecord // names outside the zones (hosts and CSV)
	Skipped []string            // what was not taken and why
}

type ImportedZone struct {
	Name    string
	TTL     int // 0 = not written in the file
	Records []store.ZoneRecord
}

func (im *Imported) add(zone string, r store.ZoneRecord) {
	r.Zone = zone
	for i := range im.Zones {
		if im.Zones[i].Name == zone {
			im.Zones[i].Records = append(im.Zones[i].Records, r)
			return
		}
	}
	im.Zones = append(im.Zones, ImportedZone{Name: zone, Records: []store.ZoneRecord{r}})
}

func (im *Imported) skip(format string, a ...any) {
	im.Skipped = append(im.Skipped, fmt.Sprintf(format, a...))
}

// under: name is in the zone (or is the zone).
func under(name, zone string) bool { return name == zone || strings.HasSuffix(name, "."+zone) }

// bestZone: the most precise of the zones containing the name, "" = none.
func bestZone(name string, zones []string) string {
	best := ""
	for _, z := range zones {
		if under(name, z) && len(z) > len(best) {
			best = z
		}
	}
	return best
}

// ParseZoneFile reads a file. Empty format = detected from the content.
// zone: the zone written in the form (may be missing); known: the zones already created.
func ParseZoneFile(text, format, zone string, known []string) (Imported, error) {
	text = strings.TrimPrefix(text, "\ufeff")
	if zone != "" {
		z, err := CheckZoneName(zone)
		if err != nil {
			return Imported{}, err
		}
		zone = z
	}
	if format == "" {
		format = guessFormat(text)
	}
	switch format {
	case FmtBIND:
		return parseBIND(text, zone)
	case FmtHosts:
		return parseHosts(text, zone, known)
	case FmtCSV:
		return parseCSV(text, zone)
	}
	return Imported{}, errors.New("unknown format")
}

// guessFormat looks at the first non-empty line.
func guessFormat(text string) string {
	for _, l := range strings.Split(text, "\n") {
		l = strings.TrimSpace(l)
		if l == "" || l[0] == '#' || l[0] == ';' {
			continue
		}
		if f := strings.Fields(l); len(f) > 1 {
			if _, err := netip.ParseAddr(f[0]); err == nil {
				return FmtHosts
			}
		}
		if cols := csvCols(strings.Split(l, string(csvSep(l)))); cols["name"] > 0 && cols["type"] > 0 {
			return FmtCSV
		}
		break
	}
	return FmtBIND
}

// ---- BIND ----

var (
	originRe = regexp.MustCompile(`(?mi)^\$ORIGIN[ \t]+(\S+)`)
	ttlRe    = regexp.MustCompile(`(?mi)^\$TTL[ \t]+(\d+)[ \t\r]*(?:;.*)?$`)
	soaRe    = regexp.MustCompile(`(?mi)^([^\s;$]\S*)\s+(?:\d+\w*\s+)?(?:IN\s+)?(?:\d+\w*\s+)?SOA\s`)
)

func parseBIND(text, zone string) (Imported, error) {
	var im Imported
	if zone == "" {
		if m := soaRe.FindStringSubmatch(text); m != nil && strings.HasSuffix(m[1], ".") {
			zone = m[1]
		} else if m := originRe.FindStringSubmatch(text); m != nil {
			zone = m[1]
		}
		z, err := CheckZoneName(zone)
		if err != nil {
			return im, errors.New("the file does not contain the zone name: enter it in the form")
		}
		zone = z
	}
	im.Zones = []ImportedZone{{Name: zone}}
	ttl := 300
	if m := ttlRe.FindStringSubmatch(text); m != nil {
		if n, err := strconv.Atoi(m[1]); err == nil {
			ttl = clampTTL(n)
			im.Zones[0].TTL = ttl
		}
	}
	text, signed := dropDNSSEC(text)
	if signed > 0 {
		im.skip("%d DNSSEC records (signatures and keys, not needed in a local zone)", signed)
	}
	zp := dns.NewZoneParser(strings.NewReader(text), zone+".", "")
	zp.SetDefaultTTL(uint32(ttl)) // $INCLUDE stays forbidden: it is the default
	n := 0
	for rr, ok := zp.Next(); ok; rr, ok = zp.Next() {
		h := rr.Header()
		if h.Rrtype == droppedType {
			continue
		}
		if n++; n > MaxImport {
			return im, errTooMany
		}
		name := strings.ToLower(strings.TrimSuffix(h.Name, "."))
		typ := dns.Type(h.Rrtype).String()
		if !under(name, zone) {
			im.skip("%s %s: outside the zone", name, typ)
			continue
		}
		r, ok := fromRR(rr)
		if !ok {
			// SOA and NS of the zone are written by nodusDNS
			if typ != "SOA" && !(typ == "NS" && name == zone) {
				im.skip("%s %s: unsupported type", name, typ)
			}
			continue
		}
		r.Host = name
		if t := clampTTL(int(h.Ttl)); t != ttl {
			r.TTL = t
		}
		im.add(zone, r)
	}
	if err := zp.Err(); err != nil {
		return im, fmt.Errorf("unreadable zone file: %s", strings.TrimPrefix(err.Error(), "dns: "))
	}
	return im, nil
}

// DNSSEC types, by name and by number (TYPEnn). 65534 is the BIND internal one.
var dnssecTypes = map[string]bool{"RRSIG": true, "NSEC": true, "DNSKEY": true, "DS": true, "NSEC3": true, "NSEC3PARAM": true,
	"CDS": true, "CDNSKEY": true, "DLV": true, "SIG": true, "KEY": true, "NXT": true, "TYPE46": true, "TYPE47": true, "TYPE48": true,
	"TYPE43": true, "TYPE50": true, "TYPE51": true, "TYPE59": true, "TYPE60": true, "TYPE32769": true, "TYPE65534": true}

// droppedType: type reserved for private use, marks the removed records.
const droppedType = 65280

// dropDNSSEC removes the DNSSEC records before reading: every program
// writes them its own way (also with numeric types) and an error there would stop
// the whole file. In their place an empty record stays, because a line without
// a name takes the one of the line before; the line breaks stay, so the errors
// point to the right line.
func dropDNSSEC(text string) (string, int) {
	var b strings.Builder
	n := 0
	for len(text) > 0 {
		end := entryEnd(text)
		e := text[:end]
		text = text[end:]
		if at := typeAt(e); at >= 0 {
			n++
			b.WriteString(strings.NewReplacer("(", " ", "\n", " ", "\r", " ").Replace(e[:at]))
			fmt.Fprintf(&b, "TYPE%d \\# 0", droppedType)
			b.WriteString(strings.Repeat("\n", max(1, strings.Count(e, "\n"))))
			continue
		}
		b.WriteString(e)
	}
	return b.String(), n
}

// entryEnd: where the first record ends, which between parentheses or quotes may
// span several lines.
func entryEnd(s string) int {
	depth, quote := 0, false
	for i := 0; i < len(s); i++ {
		switch c := s[i]; {
		case c == '\\':
			i++
		case c == '"':
			quote = !quote
		case quote:
		case c == ';':
			for i+1 < len(s) && s[i+1] != '\n' {
				i++
			}
		case c == '(':
			depth++
		case c == ')':
			depth--
		case c == '\n' && depth <= 0:
			return i + 1
		}
	}
	return len(s)
}

// typeAt: the position of the type if it is a DNSSEC record, otherwise -1.
// In front there are the name (if the line does not start with a space), the TTL and
// the class.
func typeAt(e string) int {
	if e == "" || e[0] == '$' || e[0] == ';' {
		return -1
	}
	sep := func(c byte) bool { return strings.IndexByte(" \t\r\n()", c) >= 0 }
	owner := !sep(e[0])
	for i := 0; i < len(e); {
		if sep(e[i]) {
			i++
			continue
		}
		if e[i] == ';' {
			return -1
		}
		j := i
		for j < len(e) && !sep(e[j]) && e[j] != ';' {
			j++
		}
		tok := strings.ToUpper(e[i:j])
		switch {
		case owner:
			owner = false
		case dnssecTypes[tok]:
			return i
		case tok[0] >= '0' && tok[0] <= '9', tok == "IN", tok == "CH", tok == "HS", strings.HasPrefix(tok, "CLASS"):
		default:
			return -1
		}
		i = j
	}
	return -1
}

func clampTTL(n int) int { return max(30, min(n, 604800)) }

// fromRR: the record in the panel format.
func fromRR(rr dns.RR) (store.ZoneRecord, bool) {
	r := store.ZoneRecord{Type: dns.TypeToString[rr.Header().Rrtype]}
	switch x := rr.(type) {
	case *dns.A:
		r.Value = x.A.String()
	case *dns.AAAA:
		r.Value = x.AAAA.String()
	case *dns.CNAME:
		r.Value = x.Target
	case *dns.PTR:
		r.Value = x.Ptr
	case *dns.MX:
		r.Prio, r.Value = int(x.Preference), x.Mx
	case *dns.SRV:
		r.Prio, r.Weight, r.Port, r.Value = int(x.Priority), int(x.Weight), int(x.Port), x.Target
	case *dns.TXT:
		r.Value = unescape(strings.Join(x.Txt, ""))
	case *dns.CAA:
		r.Prio, r.Value = int(x.Flag), x.Tag+" "+unescape(x.Value)
	case *dns.URI:
		r.Prio, r.Weight, r.Value = int(x.Priority), int(x.Weight), unescape(x.Target)
	case *dns.HTTPS:
		r.Prio, r.Value = svcb(&x.SVCB)
	case *dns.SVCB:
		r.Prio, r.Value = svcb(x)
	case *dns.TLSA:
		r.Value = fmt.Sprintf("%d %d %d %s", x.Usage, x.Selector, x.MatchingType, x.Certificate)
	case *dns.SSHFP:
		r.Value = fmt.Sprintf("%d %d %s", x.Algorithm, x.Type, x.FingerPrint)
	default:
		return r, false
	}
	return r, true
}

func svcb(x *dns.SVCB) (int, string) {
	f := []string{x.Target}
	for _, kv := range x.Value {
		s := kv.Key().String()
		if v := kv.String(); v != "" {
			s += "=" + v
		}
		f = append(f, s)
	}
	return int(x.Priority), strings.Join(f, " ")
}

// unescape removes the \X and \DDD sequences of zone files.
func unescape(s string) string {
	if !strings.Contains(s, `\`) {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] != '\\' || i+1 == len(s) {
			b.WriteByte(s[i])
			continue
		}
		if i+3 < len(s) {
			if n, err := strconv.ParseUint(s[i+1:i+4], 10, 8); err == nil {
				b.WriteByte(byte(n))
				i += 3
				continue
			}
		}
		i++
		b.WriteByte(s[i])
	}
	return b.String()
}

// ---- hosts ----

// parseHosts: "IP name [other names]". With a zone, the names without a dot
// go into it; the names that fit no zone become single names.
func parseHosts(text, zone string, known []string) (Imported, error) {
	var im Imported
	zones := known
	if zone != "" {
		zones = append(slices.Clone(known), zone)
	}
	n := 0
	for i, l := range strings.Split(text, "\n") {
		l, _, _ = strings.Cut(l, "#")
		f := strings.Fields(l)
		if len(f) == 0 {
			continue
		}
		ip, err := netip.ParseAddr(f[0])
		if err != nil || len(f) < 2 || ip.Zone() != "" {
			im.skip("line %d: not \"IP name\"", i+1)
			continue
		}
		if ip = ip.Unmap(); ip.IsLoopback() || ip.IsUnspecified() || ip.IsMulticast() || ip.String() == "255.255.255.255" {
			continue // localhost and the like, present in every hosts file
		}
		typ := "A"
		if ip.Is6() {
			typ = "AAAA"
		}
		for _, name := range f[1:] {
			if n++; n > MaxImport {
				return im, errTooMany
			}
			name = strings.ToLower(strings.TrimSuffix(name, "."))
			z := bestZone(name, zones)
			if z == "" && zone != "" && !strings.Contains(name, ".") {
				z = zone
			}
			if z != "" {
				im.add(z, store.ZoneRecord{Host: name, Type: typ, Value: ip.String()})
			} else {
				im.Singles = append(im.Singles, store.LocalRecord{Name: name, Type: typ, Value: ip.String()})
			}
		}
	}
	return im, nil
}

// ---- CSV ----

// csvNames: accepted headers, in Italian and in English.
var csvNames = map[string]string{
	"zone": "zone", "zona": "zone", "name": "name", "nome": "name", "host": "name", "type": "type", "tipo": "type",
	"value": "value", "valore": "value", "content": "value", "data": "value", "ttl": "ttl",
	"priority": "priority", "prio": "priority", "priorità": "priority", "priorita": "priority",
	"weight": "weight", "peso": "weight", "port": "port", "porta": "port",
	"external": "external", "fuori casa": "external", "enabled": "enabled", "attivo": "enabled",
}

var csvHeader = []string{"zone", "name", "type", "value", "ttl", "priority", "weight", "port", "external", "enabled"}

// csvCols: column (from 1) of each field recognised in the header.
func csvCols(head []string) map[string]int {
	cols := map[string]int{}
	for i, h := range head {
		if k := csvNames[strings.ToLower(strings.Trim(h, "\" \t\r"))]; k != "" && cols[k] == 0 {
			cols[k] = i + 1
		}
	}
	return cols
}

func csvSep(head string) rune {
	best, n := ',', strings.Count(head, ",")
	for _, c := range []rune{';', '\t'} {
		if k := strings.Count(head, string(c)); k > n {
			best, n = c, k
		}
	}
	return best
}

func parseCSV(text, zone string) (Imported, error) {
	var im Imported
	text = strings.TrimLeft(text, "\r\n ")
	head, _, _ := strings.Cut(text, "\n")
	r := csv.NewReader(strings.NewReader(text))
	r.Comma, r.FieldsPerRecord = csvSep(head), -1
	var cols map[string]int
	for n := 0; ; n++ {
		row, err := r.Read()
		if err == io.EOF {
			break
		}
		if err != nil {
			return im, fmt.Errorf("unreadable CSV: %v", err)
		}
		if cols == nil {
			cols = csvCols(row)
			if cols["name"] == 0 || cols["type"] == 0 || cols["value"] == 0 {
				return im, errors.New("CSV: the first line needs at least the columns name, type and value")
			}
			continue
		}
		if n > MaxImport {
			return im, errTooMany
		}
		line, _ := r.FieldPos(0)
		get := func(k string) string {
			if i := cols[k]; i > 0 && i <= len(row) {
				return strings.TrimSpace(row[i-1])
			}
			return ""
		}
		bad := ""
		num := func(k string) int {
			s := get(k)
			if s == "" {
				return 0
			}
			v, err := strconv.Atoi(s)
			if err != nil {
				bad = k
			}
			return v
		}
		rec := store.ZoneRecord{Host: get("name"), Type: strings.ToUpper(get("type")), Value: get("value"), TTL: num("ttl"),
			Prio: num("priority"), Weight: num("weight"), Port: num("port")}
		if rec.Type == "TXT" && strings.HasPrefix(rec.Value, "'") && formula(rec.Value) {
			rec.Value = rec.Value[1:]
		}
		switch strings.ToLower(get("enabled")) {
		case "0", "no", "false":
			rec.Disabled = true
		}
		mode, ip := get("external"), ""
		if _, err := netip.ParseAddr(mode); err == nil {
			mode, ip = "ip", mode
		}
		ext, err := CheckExt(rec.Type, mode, ip)
		if err != nil || bad != "" {
			im.skip("line %d: invalid value in %s", line, cmpOr(bad, "external"))
			continue
		}
		rec.Ext = ext
		z := zone
		if cols["zone"] > 0 && (z == "" || get("zone") == "") {
			z = get("zone")
		}
		switch {
		case z != "":
			name, err := CheckZoneName(z)
			if err != nil {
				im.skip("line %d: %v", line, err)
				continue
			}
			im.add(name, rec)
		case cols["zone"] > 0: // row without zone: a single name
			im.Singles = append(im.Singles, store.LocalRecord{Name: rec.Host, Type: rec.Type, Value: rec.Value, Ext: rec.Ext})
		default:
			return im, errors.New("the file does not contain the zone name: enter it in the form")
		}
	}
	return im, nil
}

func cmpOr(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

// ---- check ----

// CheckImport checks the records of a zone against the ones that remain
// (have) and among themselves. Returns the new ones, how many were already there and the rejects.
func CheckImport(recs, have []store.ZoneRecord) (ok []store.ZoneRecord, dup int, skipped []string) {
	byHost := map[string][]store.ZoneRecord{}
	for _, h := range have {
		byHost[h.Host] = append(byHost[h.Host], h)
	}
	for _, in := range recs {
		in.ID = 0
		label := in.Host + " " + in.Type
		host, err := normHost(in.Zone, in.Host)
		if err != nil {
			skipped = append(skipped, fmt.Sprintf("%s: %v", label, err))
			continue
		}
		others := slices.Clone(byHost[host])
		for i := range others {
			others[i].ID = 1 // different from the one of the new record
		}
		r, err := CheckZoneRecord(in, nil)
		if err == nil {
			if slices.ContainsFunc(others, func(o store.ZoneRecord) bool {
				return o.Type == r.Type && o.Value == r.Value && o.Prio == r.Prio && o.Weight == r.Weight && o.Port == r.Port
			}) {
				dup++
				continue
			}
			r, err = CheckZoneRecord(in, others)
		}
		if err != nil {
			skipped = append(skipped, fmt.Sprintf("%s: %v", label, err))
			continue
		}
		// MX, TXT and the like: the choice for whoever is away from home is one per name and type
		switch r.Type {
		case "A", "AAAA", "CNAME", "ALIAS":
		default:
			for _, o := range others {
				if o.Type == r.Type {
					r.Ext = o.Ext
					break
				}
			}
		}
		byHost[host] = append(byHost[host], r)
		ok = append(ok, r)
	}
	return ok, dup, skipped
}

// ---- export ----

// ExportBIND: the zone file, with a header for whoever reads it elsewhere.
func ExportBIND(z store.Zone, recs []store.ZoneRecord, nsAddr string) string {
	_, body, _ := strings.Cut(ZoneFile(z, recs, nsAddr, nil), "\n")
	return "; zone " + z.Name + " exported by nodusDNS\n" + body
}

// ExportHosts: only the addresses, with the full names.
func ExportHosts(z store.Zone, recs []store.ZoneRecord) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# zone %s exported by nodusDNS: A and AAAA records only\n", z.Name)
	for _, r := range recs {
		if r.Disabled || r.Type != "A" && r.Type != "AAAA" || strings.Contains(r.Host, "*") {
			continue
		}
		name := z.Name
		if r.Host != "@" {
			name = r.Host + "." + z.Name
		}
		fmt.Fprintf(&b, "%s\t%s\n", r.Value, name)
	}
	return b.String()
}

// formula: a spreadsheet would run this text, or it is one already protected
// (with ' in front, as in the export of the query log).
func formula(s string) bool {
	s = strings.TrimLeft(s, "'")
	return s != "" && strings.ContainsRune("=+-@", rune(s[0]))
}

// ExportCSV: all the columns, can be imported again without losing anything.
func ExportCSV(w io.Writer, recs []store.ZoneRecord, singles []store.LocalRecord) error {
	c := csv.NewWriter(w)
	c.Write(csvHeader)
	num := func(n int) string {
		if n == 0 {
			return ""
		}
		return strconv.Itoa(n)
	}
	for _, r := range recs {
		on := "1"
		if r.Disabled {
			on = "0"
		}
		v := r.Value
		switch r.Type { // the final dot says the name is complete (e.g. a zone with a single label)
		case "CNAME", "PTR", "ALIAS", "MX", "SRV":
			v = strings.TrimSuffix(v, ".") + "."
		case "TXT": // the only free text; the import takes the ' away
			if formula(v) {
				v = "'" + v
			}
		}
		c.Write([]string{r.Zone, r.Host, r.Type, v, num(r.TTL), num(r.Prio), num(r.Weight), num(r.Port), r.Ext, on})
	}
	for _, l := range singles {
		c.Write([]string{"", l.Name, l.Type, l.Value, "", "", "", "", l.Ext, "1"})
	}
	c.Flush()
	return c.Error()
}
