package resolver

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"nodusdns/internal/cdb"
	"nodusdns/internal/store"
)

func TestParseAddrs(t *testing.T) {
	a, err := ParseAddrs("9.9.9.9, 2620:fe::fe 1.2.3.4:5353", store.ProtoDoT)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(a, " ") != "9.9.9.9:853 [2620:fe::fe]:853 1.2.3.4:5353" {
		t.Fatalf("%v", a)
	}
	if _, err := ParseAddrs("bogus", store.ProtoPlain); err == nil {
		t.Fatal("want an error")
	}
}

func TestCheckRecord(t *testing.T) {
	ok := [][3]string{{"NAS.home.", "a", "10.0.0.2"}, {"nas", "AAAA", "fd00::2"}, {"tv.home", "CNAME", "nas.home"}}
	for _, c := range ok {
		if _, _, _, err := CheckRecord(c[0], c[1], c[2]); err != nil {
			t.Errorf("%v: %v", c, err)
		}
	}
	bad := [][3]string{{"x.home", "A", "fd00::1"}, {"x.home", "AAAA", "10.0.0.1"}, {"x y", "A", "1.1.1.1"}, {"x.home", "MX", "a"}}
	for _, c := range bad {
		if _, _, _, err := CheckRecord(c[0], c[1], c[2]); err == nil {
			t.Errorf("%v: want an error", c)
		}
	}
}

func TestApply(t *testing.T) {
	dir := t.TempDir()
	st, err := store.Open(filepath.Join(dir, "t.db"), nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.SeedUpstreams(Presets); err != nil {
		t.Fatal(err)
	}
	m, _ := New(st, dir, "127.0.0.1:1")
	st.AddCondZone("corp.example", "10.0.0.1", true)
	st.AddLocalRecord("nas.home", "A", "10.0.0.2", "")
	st.AddLocalRecord("nas.home", "A", "10.0.0.3", "")
	st.AddLocalRecord("tv.home", "CNAME", "nas.home", "")
	if err := m.Apply("corp.example"); err != nil {
		t.Fatal(err)
	}
	v, ok, _ := cdb.Get(filepath.Join(dir, "records.cdb"), "tv.home")
	if !ok || string(v) != "A=10.0.0.2,10.0.0.3" {
		t.Fatalf("alias tv.home: %q", v)
	}
	fw, _ := os.ReadFile(filepath.Join(dir, "recursor", "forward.yml"))
	if !strings.Contains(string(fw), "9.9.9.9:853") || !strings.Contains(string(fw), "zone: corp.example") {
		t.Fatalf("forward.yml:\n%s", fw)
	}
	nta, _ := os.ReadFile(filepath.Join(dir, "recursor", "nta.lua"))
	if !strings.Contains(string(nta), `addNTA("corp.example"`) {
		t.Fatalf("nta.lua:\n%s", nta)
	}
	// full recursion: no "." zone
	m.SetMode(ModeRecursive)
	m.Apply()
	fw, _ = os.ReadFile(filepath.Join(dir, "recursor", "forward.yml"))
	if strings.Contains(string(fw), "zone: .\n") {
		t.Fatalf("zone . present in recursive mode:\n%s", fw)
	}
}

func TestZoneRecords(t *testing.T) {
	z := "home"
	chk := func(r store.ZoneRecord, others ...store.ZoneRecord) (store.ZoneRecord, error) {
		r.Zone = z
		return CheckZoneRecord(r, others)
	}
	r, err := chk(store.ZoneRecord{Host: "NAS.home.", Type: "a", Value: "10.0.0.2"})
	if err != nil || r.Host != "nas" || r.Type != "A" {
		t.Fatalf("A: %+v %v", r, err)
	}
	if _, err := chk(store.ZoneRecord{Host: "x", Type: "A", Value: "fd00::1"}); err == nil {
		t.Fatal("A with IPv6 accepted")
	}
	r, err = chk(store.ZoneRecord{Host: "tv", Type: "CNAME", Value: "nas"})
	if err != nil || r.Value != "nas.home" {
		t.Fatalf("relative CNAME: %+v %v", r, err)
	}
	if _, err := chk(store.ZoneRecord{Host: "@", Type: "CNAME", Value: "nas"}); err == nil {
		t.Fatal("CNAME at the root accepted")
	}
	if _, err := chk(store.ZoneRecord{ID: 2, Host: "nas", Type: "CNAME", Value: "x.y"}, store.ZoneRecord{ID: 1, Host: "nas", Type: "A"}); err == nil {
		t.Fatal("CNAME with other records accepted")
	}
	r, err = chk(store.ZoneRecord{Host: "_sip._tcp", Type: "SRV", Value: "nas", Prio: 10, Weight: 5, Port: 5060})
	if err != nil || RData(r) != "10 5 5060 nas.home." {
		t.Fatalf("SRV: %q %v", RData(r), err)
	}
	r, _ = chk(store.ZoneRecord{Host: "*", Type: "A", Value: "10.0.0.9"})
	if r.Host != "*" {
		t.Fatalf("wildcard: %+v", r)
	}
	r, err = chk(store.ZoneRecord{Type: "CAA", Value: `issue "letsencrypt.org"`})
	if err != nil || RData(r) != `0 issue "letsencrypt.org"` {
		t.Fatalf("CAA: %q %v", RData(r), err)
	}
	long := strings.Repeat("a", 300) + `"\`
	r, _ = chk(store.ZoneRecord{Type: "TXT", Value: long})
	if got := RData(r); !strings.HasPrefix(got, `"`+strings.Repeat("a", 255)+`" "aaaa`) || !strings.HasSuffix(got, `\"\\"`) {
		t.Fatalf("TXT: %s", got)
	}
	f := ZoneFile(store.Zone{Name: z, TTL: 300, Serial: 2026120701}, []store.ZoneRecord{{Host: "nas", Type: "A", Value: "10.0.0.2"}}, "10.0.0.53", nil)
	for _, want := range []string{"$ORIGIN home.", "2026120701", "ns IN A 10.0.0.53", "nas IN A 10.0.0.2"} {
		if !strings.Contains(f, want) {
			t.Fatalf("missing %q in\n%s", want, f)
		}
	}
	for _, c := range []struct {
		r    store.ZoneRecord
		want string
	}{
		{store.ZoneRecord{Type: "HTTPS", Prio: 1, Value: ". alpn=h2,h3 ipv4hint=10.0.0.2"}, "1 . alpn=h2,h3 ipv4hint=10.0.0.2"},
		{store.ZoneRecord{Host: "svc", Type: "SVCB", Prio: 1, Value: "nas port=8443"}, "1 nas.home. port=8443"},
		{store.ZoneRecord{Host: "_443._tcp.nas", Type: "TLSA", Value: "3 1 0 ABCDEF01"}, "3 1 0 abcdef01"},
		{store.ZoneRecord{Host: "nas", Type: "SSHFP", Value: "4 2 " + strings.Repeat("ab", 32)}, "4 2 " + strings.Repeat("ab", 32)},
		{store.ZoneRecord{Host: "_http._tcp", Type: "URI", Prio: 10, Weight: 1, Value: "https://nas.home/"}, `10 1 "https://nas.home/"`},
	} {
		r, err := chk(c.r)
		if err != nil || RData(r) != c.want {
			t.Errorf("%s: %q %v", c.r.Type, RData(r), err)
		}
	}
	for _, bad := range []store.ZoneRecord{
		{Type: "HTTPS", Prio: 1, Value: ". alpn=\"x\""},
		{Type: "TLSA", Value: "4 1 1 ab"},
		{Type: "SSHFP", Value: "4 2 xyz"},
		{Type: "SSHFP", Value: "4 2 abcd"},
		{Type: "TLSA", Value: "3 1 1 abcd"},
		{Type: "URI", Value: "not a uri"},
		{Type: "HTTPS", Prio: 0, Value: ". alpn=h2"},
	} {
		if _, err := chk(bad); err == nil {
			t.Errorf("accepted: %+v", bad)
		}
	}
	if _, err := chk(store.ZoneRecord{Type: "ALIAS", Value: "example.com"}); err != nil {
		t.Errorf("ALIAS at the root: %v", err)
	}
	if _, err := chk(store.ZoneRecord{ID: 5, Type: "A", Value: "10.0.0.1"}, store.ZoneRecord{ID: 4, Host: "@", Type: "ALIAS"}); err == nil {
		t.Error("A together with ALIAS accepted")
	}
	af := ZoneFile(store.Zone{Name: z, TTL: 300, Serial: 1}, []store.ZoneRecord{
		{Host: "@", Type: "ALIAS", Value: "example.com"},
		{Host: "off", Type: "A", Value: "10.0.0.5", Disabled: true},
	}, "", func(string) ([]string, []string) { return []string{"1.2.3.4"}, nil })
	if !strings.Contains(af, "@ IN A 1.2.3.4") || !strings.Contains(af, "; disabled: off") {
		t.Errorf("ALIAS/disabled:\n%s", af)
	}
	for _, bad := range []string{"", "a..b", "-x", "ca sa"} {
		if _, err := CheckZoneName(bad); err == nil {
			t.Fatalf("zone %q accepted", bad)
		}
	}
}

func TestParseForwarderList(t *testing.T) {
	in := "cloudflare-dns.com (1.1.1.1:853)\ncloudflare-dns.com (1.0.0.1:853)\r\ncloudflare-dns.com ([2606:4700:4700::1111]:853)" +
		"dns.quad9.net (9.9.9.9:853)dns.quad9.net ([2620:fe::fe]:853)"
	g, ok, err := ParseForwarderList(in, store.ProtoDoT)
	if !ok || err != nil || len(g) != 2 || g[0].Name != "cloudflare-dns.com" || g[0].Host != g[0].Name || g[0].Proto != store.ProtoDoT ||
		len(strings.Fields(g[0].Addrs)) != 3 || len(strings.Fields(g[1].Addrs)) != 2 {
		t.Fatalf("%+v %v %v", g, ok, err)
	}
	a, err := ParseAddrs(g[0].Addrs, store.ProtoDoT)
	if err != nil || a[2] != "[2606:4700:4700::1111]:853" {
		t.Fatalf("%v %v", a, err)
	}
	if _, ok, _ := ParseForwarderList("9.9.9.9 [2620:fe::fe]:853", store.ProtoDoT); ok {
		t.Error("list of IPs taken for Technitium format")
	}
	for in, want := range map[string]store.Upstream{
		"https://dns.quad9.net/dns-query (9.9.9.9)": {Host: "dns.quad9.net", Path: "/dns-query", Proto: store.ProtoDoH, Addrs: "9.9.9.9"},
		"quic://dns.adguard-dns.com (94.140.14.14)": {Host: "dns.adguard-dns.com", Proto: store.ProtoDoQ, Addrs: "94.140.14.14"},
		"dns.google (8.8.8.8:53)":                   {Host: "dns.google", Proto: store.ProtoPlain, Addrs: "8.8.8.8:53"},
	} {
		want.Name = want.Host
		g, ok, err := ParseForwarderList(in, store.ProtoDoT)
		if !ok || err != nil || len(g) != 1 || g[0].Host != want.Host || g[0].Path != want.Path || g[0].Proto != want.Proto || g[0].Addrs != want.Addrs {
			t.Errorf("%q: %+v %v %v", in, g, ok, err)
		}
	}
	for _, bad := range []string{"x (ftp://dns.google/dns-query)", "a.it (1.1.1.1) garbage", "a.it (nonip)"} {
		if _, _, err := ParseForwarderList(bad, store.ProtoDoT); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestSplitServer(t *testing.T) {
	for in, want := range map[string][4]string{
		"":                              {"", "", "", "dot"},
		"dns.quad9.net":                 {"dns.quad9.net", "", "", "dot"},
		"https://dns.quad9.net":         {"dns.quad9.net", "/dns-query", "", "doh"},
		"https://dns.x.it:8443/abc/doh": {"dns.x.it", "/abc/doh", "8443", "doh"},
		"tls://dns.quad9.net":           {"dns.quad9.net", "", "", "dot"},
		"quic://dns.adguard-dns.com":    {"dns.adguard-dns.com", "", "", "doq"},
	} {
		h, p, port, proto, err := SplitServer(in, "dot")
		if err != nil || [4]string{h, p, port, proto} != want {
			t.Errorf("%q: %q %q %q %q %v", in, h, p, port, proto, err)
		}
	}
	for _, bad := range []string{"http://dns.quad9.net", "https://", "a b"} {
		if _, _, _, _, err := SplitServer(bad, "dot"); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

// Forwarders of every type: DoT with the name to verify, DoH through
// dnsdist, DoQ through the local service; without them the files empty or disappear.
func TestWriteUpstreams(t *testing.T) {
	m := newTestManager(t)
	tls := true
	m.TLSCheck = func() bool { return tls }
	ups := []store.Upstream{
		{Name: "a", Addrs: "9.9.9.9 2620:fe::fe", Host: "dns.quad9.net", Proto: store.ProtoDoT},
		{Name: "b", Addrs: "1.1.1.1", Proto: store.ProtoDoT},
		{Name: "c", Addrs: "1.0.0.1", Host: "cloudflare-dns.com", Path: "/dns-query", Proto: store.ProtoDoH},
		{Name: "c2", Addrs: "9.9.9.9 [2620:fe::fe]:8443", Host: "dns.quad9.net", Path: "/dns-query", Proto: store.ProtoDoH},
		{Name: "d", Addrs: "94.140.14.140", Host: "unfiltered.adguard-dns.com", Proto: store.ProtoDoQ},
		{Name: "e", Addrs: "10.0.0.1", Proto: store.ProtoPlain},
	}
	fw, err := m.writeUpstreams(ups)
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(fw, " "); got != "9.9.9.9:853 [2620:fe::fe]:853 1.1.1.1:853 127.0.0.1:5309 127.0.0.1:5310 10.0.0.1:53" {
		t.Fatalf("forwarder: %s", got)
	}
	l := LocalForwarders(m.dir)
	if len(l) != 1 || l[0].Addrs[0] != "94.140.14.140:853" || l[0].Proto != "doq" {
		t.Fatalf("forwarder.json: %+v", l)
	}
	doh, _ := os.ReadFile(filepath.Join(m.dir, DoHOutFile))
	if string(doh) != "1.0.0.1:443 cloudflare-dns.com /dns-query\n9.9.9.9:443 dns.quad9.net /dns-query\n[2620:fe::fe]:8443 dns.quad9.net /dns-query\n" || DoHForwarders(m.dir) != 3 {
		t.Fatalf("doh_out.txt:\n%s", doh)
	}
	inc := filepath.Join(m.dir, "recursor", "inc", "upstream.yml")
	y, _ := os.ReadFile(inc)
	for _, want := range []string{"subject_name: dns.quad9.net", "9.9.9.9/32", "2620:fe::fe/128", "validate_certificate: true"} {
		if !strings.Contains(string(y), want) {
			t.Errorf("upstream.yml without %q:\n%s", want, y)
		}
	}
	if strings.Contains(string(y), "1.1.1.1") {
		t.Error("forwarder without name among those to verify")
	}
	tls = false
	if _, err := m.writeUpstreams(ups[:2]); err != nil {
		t.Fatal(err)
	}
	if y, _ := os.ReadFile(inc); strings.Contains(string(y), "tls_configurations") {
		t.Error("old Recursor: tls_configurations would make it refuse the configuration")
	}
	if len(LocalForwarders(m.dir)) != 0 {
		t.Error("forwarder.json left without DoQ forwarders")
	}
	if DoHForwarders(m.dir) != 0 {
		t.Error("doh_out.txt not emptied without DoH forwarders")
	}
}

func TestAdvancedOptions(t *testing.T) {
	m := newTestManager(t)
	if m.Advanced() != AdvancedDefault {
		t.Fatalf("defaults: %+v", m.Advanced())
	}
	bad := AdvancedDefault
	bad.Timeout = 50
	if m.SetAdvanced(bad) == nil {
		t.Error("timeout too low accepted")
	}
	adv := Advanced{QNameMin: false, Timeout: 800, MaxQPerQ: 50, MaxDepth: 20, MaxTotal: 7000}
	if err := m.SetAdvanced(adv); err != nil {
		t.Fatal(err)
	}
	os.MkdirAll(filepath.Join(m.dir, "recursor", "inc"), 0o755)
	if err := m.writeOptions(); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(filepath.Join(m.dir, "recursor", "inc", "options.yml"))
	want := "recursor:\n  qname_minimization: false\n  max_recursion_depth: 20\noutgoing:\n  network_timeout: 800\n"
	if !strings.HasSuffix(string(b), want) {
		t.Errorf("options.yml:\n%s", b)
	}
	if err := m.WipeCache("."); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(filepath.Join(m.dir, "recursor", "reload")); string(b) != ".\n" {
		t.Errorf("reload = %q", b)
	}
}

func newTestManager(t *testing.T) *Manager {
	t.Helper()
	dir := t.TempDir()
	st, err := store.Open(filepath.Join(dir, "t.db"), nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	m, err := New(st, dir, "127.0.0.1:1")
	if err != nil {
		t.Fatal(err)
	}
	return m
}

// CAA: only plain text, like TXT.
func TestCAACharacters(t *testing.T) {
	for v, ok := range map[string]bool{
		"issue letsencrypt.org":       true,
		"issue ;":                     true,
		"iodef mailto:me@example.com": true,
		"issue a\x01b.org":            false,
		"issue a.org\nx":              false,
		"issue a\x7f.org":             false,
		"issue caff\u00e8.org":        false,
		"issue a.org; accounturi=\tx": false,
	} {
		_, err := CheckZoneRecord(store.ZoneRecord{Zone: "home.example", Host: "@", Type: "CAA", Value: v}, nil)
		if (err == nil) != ok {
			t.Errorf("%q: %v", v, err)
		}
	}
}
