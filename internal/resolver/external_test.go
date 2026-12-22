package resolver

import (
	"testing"

	"nodusdns/internal/store"
)

func TestExternal(t *testing.T) {
	z := []store.Zone{{Name: "home.example"}}
	rec := func(h, typ, v, ext string) store.ZoneRecord {
		return store.ZoneRecord{Zone: "home.example", Host: h, Type: typ, Value: v, Ext: ext}
	}
	got := External(z, []store.ZoneRecord{
		rec("@", "A", "10.0.0.1", ""),
		rec("@", "MX", "mail.home.example", "same"),
		rec("nas", "A", "10.0.0.2", ""),
		rec("web", "A", "10.0.0.3", "203.0.113.9"),
		rec("vpn", "A", "198.51.100.1", "same"),
		rec("a.b", "A", "10.0.0.4", ""),
		rec("www", "CNAME", "web.home.example", "same"),
		rec("secret", "CNAME", "nas.home.example", "same"),
		rec("cdn", "CNAME", "x.example.net", "same"),
		rec("alias", "ALIAS", "x.example.net", "same"),
		rec("alt", "CNAME", "nas.home.example", "2001:db8::1"),
		rec("*", "A", "10.0.0.5", "203.0.113.5"),
		rec("star", "CNAME", "any.home.example", "same"),
		{Zone: "home.example", Host: "off", Type: "A", Value: "1.2.3.4", Ext: "same", Disabled: true},
		rec("nas2", "A", "10.0.0.7", "same"),
	}, []store.LocalRecord{{Name: "nas2.home.example", Type: "A", Value: "10.0.0.8"}, {Name: "tv.lan", Type: "A", Value: "10.0.0.9", Ext: "same"}})
	want := map[string]string{
		"home.example": "T=MX", "nas.home.example": "-", "web.home.example": "A=203.0.113.9", "vpn.home.example": "A=198.51.100.1",
		"a.b.home.example": "-", "b.home.example": "-", "www.home.example": "A=203.0.113.9", "secret.home.example": "-",
		"cdn.home.example": "T=*", "alias.home.example": "T=A,AAAA", "alt.home.example": "AAAA=2001:db8::1", "*.home.example": "A=203.0.113.5",
		"star.home.example": "A=203.0.113.5", "nas2.home.example": "-", "tv.lan": "A=10.0.0.9",
	}
	for n, w := range want {
		if got[n] != w {
			t.Errorf("%s: %q, want %q", n, got[n], w)
		}
	}
	for n := range got {
		if _, ok := want[n]; !ok {
			t.Errorf("extra: %s = %s", n, got[n])
		}
	}
}

func TestCheckExt(t *testing.T) {
	if v, err := CheckExt("A", "ip", " 203.0.113.1 "); err != nil || v != "203.0.113.1" {
		t.Error(v, err)
	}
	for _, c := range [][3]string{{"MX", "ip", "203.0.113.1"}, {"A", "ip", "x"}, {"A", "nosuch", ""}} {
		if _, err := CheckExt(c[0], c[1], c[2]); err == nil {
			t.Error(c)
		}
	}
}
