package resolver

// Split DNS: what whoever is not at home sees of the local zones.
//
// extzones.cdb: the local zones (dnsdist looks up by suffix).
// ext.cdb: name -> answer, "A=ip,ip;AAAA=ip;T=MX,TXT". A and AAAA are given by
// dnsdist; the types in T (or "T=*") go to the Recursor as at home. Value "-"
// = the name exists but is not visible: it keeps the wildcard (*) from applying to it.
// A name of the zone that is not in ext.cdb does not exist.

import (
	"errors"
	"net/netip"
	"path/filepath"
	"slices"
	"sort"
	"strings"

	"nodusdns/internal/cdb"
	"nodusdns/internal/store"
)

// CheckExt normalises the away-from-home answer of a record of type typ.
func CheckExt(typ, mode, ip string) (string, error) {
	switch mode {
	case "", "hide":
		return store.ExtHide, nil
	case "same":
		return store.ExtSame, nil
	case "ip":
		switch typ {
		case "A", "AAAA", "CNAME", "ALIAS":
		default:
			return "", errors.New("the alternative IP only applies to A, AAAA, CNAME and ALIAS")
		}
		a, err := netip.ParseAddr(strings.TrimSpace(ip))
		if err != nil || a.Zone() != "" {
			return "", errors.New("invalid address for devices away from home")
		}
		return a.Unmap().String(), nil
	}
	return "", errors.New("invalid choice")
}

type extName struct {
	a, aaaa []string
	types   []string // they go to the Recursor; "*" = all
}

func (e *extName) addIP(s string) {
	if ip, err := netip.ParseAddr(s); err == nil {
		if ip.Is4() {
			e.a = append(e.a, s)
		} else {
			e.aaaa = append(e.aaaa, s)
		}
	}
}

func (e *extName) String() string {
	var p []string
	uniq := func(v []string) string {
		v = slices.Clone(v)
		slices.Sort(v)
		return strings.Join(slices.Compact(v), ",")
	}
	if len(e.a) > 0 {
		p = append(p, "A="+uniq(e.a))
	}
	if len(e.aaaa) > 0 {
		p = append(p, "AAAA="+uniq(e.aaaa))
	}
	if len(e.types) > 0 {
		p = append(p, "T="+uniq(e.types))
	}
	if len(p) == 0 {
		return "-"
	}
	return strings.Join(p, ";")
}

type extAlias struct{ name, target, typ string }

// External computes the external view of zones and single names.
func External(zones []store.Zone, recs []store.ZoneRecord, singles []store.LocalRecord) map[string]string {
	out := map[string]*extName{}
	get := func(n string) *extName {
		if out[n] == nil {
			out[n] = &extName{}
		}
		return out[n]
	}
	inZone := func(n string) bool {
		for _, z := range zones {
			if n == z.Name || strings.HasSuffix(n, "."+z.Name) {
				return true
			}
		}
		return false
	}
	var aliases []extAlias
	// single names win over the zone records, as at home
	single := map[string]bool{}
	for _, r := range singles {
		single[r.Name] = true
		e := get(r.Name)
		switch {
		case r.Ext == store.ExtHide:
		case r.Ext != store.ExtSame:
			e.addIP(r.Ext)
		case r.Type == "CNAME":
			aliases = append(aliases, extAlias{r.Name, r.Value, "SINGLE"})
		default:
			e.addIP(r.Value)
		}
	}
	for _, r := range recs {
		if r.Disabled {
			continue
		}
		n := r.Zone
		if r.Host != "@" {
			n = r.Host + "." + r.Zone
		}
		if single[n] {
			continue
		}
		e := get(n)
		// intermediate names (b.zone for a.b.zone) exist even without records
		for p := n; ; {
			_, rest, ok := strings.Cut(p, ".")
			if !ok || rest == r.Zone || !strings.HasSuffix(rest, "."+r.Zone) {
				break
			}
			get(rest)
			p = rest
		}
		switch {
		case r.Ext == store.ExtHide:
		case r.Ext != store.ExtSame:
			e.addIP(r.Ext)
		case r.Type == "A" || r.Type == "AAAA":
			e.addIP(r.Value)
		case r.Type == "CNAME" || r.Type == "ALIAS":
			aliases = append(aliases, extAlias{n, r.Value, r.Type})
		default:
			e.types = append(e.types, r.Type)
		}
	}
	// visible aliases: if they point outside the Recursor follows them; if they point to a
	// local name the addresses that name shows away from home apply
	byName := map[string]extAlias{}
	for _, a := range aliases {
		byName[a.name] = a
	}
	find := func(n string) (string, bool) {
		if out[n] != nil {
			return n, true
		}
		for p := n; ; {
			_, rest, ok := strings.Cut(p, ".")
			if !ok {
				return "", false
			}
			if out["*."+rest] != nil {
				return "*." + rest, true
			}
			if out[rest] != nil {
				return "", false
			}
			p = rest
		}
	}
	for _, a := range aliases {
		e, t := out[a.name], a.target
		for depth := 0; depth < 8; depth++ {
			if !single[t] && !inZone(t) {
				switch {
				case a.typ == "SINGLE", depth > 0:
					// the app flattens the aliases: it is done in writeExternal
					e.types = append(e.types, "@"+t)
				case a.typ == "ALIAS":
					e.types = append(e.types, "A", "AAAA")
				default:
					e.types = append(e.types, "*")
				}
				break
			}
			k, ok := find(t)
			if !ok {
				break
			}
			next, isAlias := byName[k]
			if !isAlias {
				e.a, e.aaaa = append(e.a, out[k].a...), append(e.aaaa, out[k].aaaa...)
				break
			}
			t = next.target
		}
	}
	vals := map[string]string{}
	for n, e := range out {
		vals[n] = e.String()
	}
	return vals
}

func (m *Manager) writeExternal() error {
	zones, err := m.st.Zones()
	if err != nil {
		return err
	}
	recs, err := m.st.ZoneRecords("")
	if err != nil {
		return err
	}
	singles, err := m.st.LocalRecords()
	if err != nil {
		return err
	}
	vals := External(zones, recs, singles)
	names := make([]string, 0, len(vals))
	for n := range vals {
		names = append(names, n)
	}
	sort.Strings(names)
	out := make([][]byte, len(names))
	for i, n := range names {
		v := vals[n]
		if strings.Contains(v, "@") { // "T=@target": addresses to ask the Recursor for
			var e extName
			for _, p := range strings.Split(v, ";") {
				k, list, _ := strings.Cut(p, "=")
				for _, x := range strings.Split(list, ",") {
					switch {
					case strings.HasPrefix(x, "@"):
						a, aaaa := m.follow(x[1:], nil, 0)
						e.a, e.aaaa = append(e.a, a...), append(e.aaaa, aaaa...)
					case k == "T":
						e.types = append(e.types, x)
					default:
						e.addIP(x)
					}
				}
			}
			v = e.String()
		}
		out[i] = []byte(v)
	}
	zn := make([]string, len(zones))
	for i, z := range zones {
		zn[i] = z.Name
	}
	sort.Strings(zn)
	if err := cdb.WriteFile(filepath.Join(m.dir, "extzones.cdb"), zn, []byte("1")); err != nil {
		return err
	}
	return cdb.WriteFileValues(filepath.Join(m.dir, "ext.cdb"), names, out)
}
