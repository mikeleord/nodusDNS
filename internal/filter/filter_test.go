package filter

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"nodusdns/internal/cdb"
	"nodusdns/internal/store"
)

func TestParseList(t *testing.T) {
	in := `# comment
! another comment
example.com
*.wild.example
0.0.0.0 hosts.example
127.0.0.1 localhost
||adguard.example^
||complex.example^$third-party
@@||allowed.example^
popup.example##.banner
||popup.example^$dnsrewrite=ad-block.dns.adguard.com
||safe.example^$dnsrewrite=forcesafesearch.example
/regex/
UPPER.Example.
bad_domain
`
	var got []string
	n, skipped, err := ParseList(strings.NewReader(in), FormatAuto, Sink{Block: func(d string) { got = append(got, d) }})
	if err != nil {
		t.Fatal(err)
	}
	want := "example.com wild.example hosts.example adguard.example popup.example upper.example"
	if strings.Join(got, " ") != want {
		t.Fatalf("got %q", got)
	}
	if n != 8 || skipped != 5 { // also the exception and the regex
		t.Fatalf("n=%d skipped=%d", n, skipped)
	}
}

func TestCoveredByParent(t *testing.T) {
	set := map[string]bool{"example.com": true, "a.b.c.org": true}
	cases := map[string]bool{
		"x.example.com": true, "y.x.example.com": true, "example.com": false,
		"c.org": false, "z.a.b.c.org": true, "b.c.org": false,
	}
	for d, want := range cases {
		if got := coveredByParent(d, func(s string) bool { return set[s] }); got != want {
			t.Errorf("%s: %v", d, got)
		}
	}
}

func TestParseServices(t *testing.T) {
	js := `{"blocked_services":[{"id":"yt","name":"YouTube","group":"streaming",
	  "rules":["||youtube.com^","||youtu.be^","/regex/"]}]}`
	s, err := ParseServices([]byte(js))
	if err != nil || len(s) != 1 || len(s[0].Domains) != 2 {
		t.Fatalf("%v %+v", err, s)
	}
}

// Full rebuild without network: lists and services already "cached".
func TestRebuildOffline(t *testing.T) {
	dir := t.TempDir()
	st, err := store.Open(filepath.Join(dir, "t.db"), []store.CatalogEntry{
		{Name: "Test", URL: "http://invalid.test/list", Default: true},
	})
	if err != nil {
		t.Fatal(err)
	}
	m, err := New(st, dir, 0)
	if err != nil {
		t.Fatal(err)
	}
	srcs, _ := st.Sources()
	os.WriteFile(m.listPath(srcs[0].ID), []byte("ads.example\ntrack.ads.example\nother.example\n"), 0o644)
	os.WriteFile(filepath.Join(dir, "services.json"), []byte(`{"blocked_services":[
	  {"id":"yt","name":"YouTube","group":"streaming","rules":["||youtube.com^"]}]}`), 0o644)
	st.SetServices([]string{"yt"})
	st.AddCustom("mine.example", "block")
	st.AddCustom("other.example", "allow")

	if err := m.Rebuild(false); err != nil {
		t.Fatal(err)
	}
	if s := m.Status(); s.BlockKeys != 4 || s.AllowKeys != 1 { // track.ads.example covered by ads.example
		t.Fatalf("status %+v", s)
	}
	for _, k := range []string{"ads.example", "youtube.com", "mine.example", "other.example"} {
		if ok, _ := cdb.Lookup(filepath.Join(dir, "block.cdb"), k); !ok {
			t.Errorf("%s missing in block.cdb", k)
		}
	}
	if r := m.Check("www.YouTube.com"); !r.Blocked || !strings.Contains(r.Reasons[0], "YouTube") {
		t.Errorf("youtube: %+v", r)
	}
	if r := m.Check("x.other.example"); r.Blocked || r.AllowBy != "other.example" {
		t.Errorf("exception: %+v", r)
	}
	if r := m.Check("free.example"); r.Blocked {
		t.Errorf("free: %+v", r)
	}
	if ok, _ := cdb.Lookup(filepath.Join(dir, "nx.cdb"), "use-application-dns.net"); ok {
		t.Error("canary domains active without anti-bypass")
	}
	st.SetSetting("antibypass", "1")
	if err := m.Rebuild(false); err != nil {
		t.Fatal(err)
	}
	if ok, _ := cdb.Lookup(filepath.Join(dir, "nx.cdb"), "mask.icloud.com"); !ok {
		t.Error("mask.icloud.com missing in nx.cdb")
	}
	if r := m.Check("use-application-dns.net"); !r.Blocked {
		t.Errorf("canary: %+v", r)
	}
	if b, _ := os.ReadFile(filepath.Join(dir, "block_mode")); string(b) != "zero\ncname=1\nrebind=1\n" {
		t.Errorf("block_mode %q", b)
	}
	m.SetOption(OptRebind, false)
	if bad, _ := m.SetRebindOK("My.NAS.example.org\n  home, bad..x"); len(bad) != 1 {
		t.Errorf("skipped: %v", bad)
	}
	if b, _ := os.ReadFile(filepath.Join(dir, "block_mode")); string(b) != "zero\ncname=1\nrebind=0\n" {
		t.Errorf("block_mode %q", b)
	}
	for _, d := range []string{"my.nas.example.org", "home", "plex.direct"} {
		if ok, _ := cdb.Lookup(filepath.Join(dir, "rebind_ok.cdb"), d); !ok {
			t.Errorf("%s missing in rebind_ok.cdb", d)
		}
	}
}

// At the first start the DNS is not ready: the missing addresses are looked
// for again at the next check, not after an hour.
func TestSafeSearchRetry(t *testing.T) {
	dir := t.TempDir()
	st, err := store.Open(filepath.Join(dir, "db"), nil)
	if err != nil {
		t.Fatal(err)
	}
	m, err := New(st, dir, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	ready := false
	m.Resolve = func(context.Context, string) ([]string, error) {
		if !ready {
			return nil, errors.New("offline")
		}
		return []string{"192.0.2.1"}, nil
	}
	due := func(age time.Duration) bool {
		m.safeMu.Lock()
		m.safeLast = time.Now().Add(-age)
		m.safeMu.Unlock()
		return m.safeDue()
	}
	bing := func() string {
		v, _, _ := cdb.Get(filepath.Join(dir, "safe_profile.cdb"), "www.bing.com")
		return string(v)
	}
	if err := m.WriteSafe(); err != nil {
		t.Fatal(err)
	}
	if v := bing(); v != "" {
		t.Fatalf("bing without DNS: %q", v)
	}
	if m.safeDue() {
		t.Error("tried again at once")
	}
	if !due(10 * time.Minute) {
		t.Error("address missing: not tried again after 10 minutes")
	}
	ready = true
	if err := m.WriteSafe(); err != nil {
		t.Fatal(err)
	}
	if v := bing(); v != "A=192.0.2.1" {
		t.Errorf("bing after the retry: %q", v)
	}
	if due(10 * time.Minute) {
		t.Error("all found: tried again after 10 minutes")
	}
	if !due(time.Hour) {
		t.Error("not renewed after an hour")
	}
}

func TestSafeSearch(t *testing.T) {
	dir := t.TempDir()
	st, err := store.Open(filepath.Join(dir, "db"), nil)
	if err != nil {
		t.Fatal(err)
	}
	m, err := New(st, dir, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	m.Resolve = func(_ context.Context, n string) ([]string, error) {
		if n == "strict.bing.com" {
			return []string{"150.171.27.16", "2620:1ec:33::16"}, nil
		}
		return nil, errors.New("offline")
	}
	if err := m.SetSafe("youtube", "nope"); err == nil {
		t.Fatal("invalid mode accepted")
	}
	m.SetSafe("google", "on")
	m.SetSafe("bing", "on")
	m.SetSafe("youtube", "strict")
	get := func(k string) string {
		v, _, _ := cdb.Get(filepath.Join(dir, "safe.cdb"), k)
		return string(v)
	}
	if v := get("www.google.it"); v != "A=216.239.38.120;AAAA=2001:4860:4802:32::78" {
		t.Errorf("google (fallback): %q", v)
	}
	if v := get("www.bing.com"); v != "A=150.171.27.16;AAAA=2620:1ec:33::16" {
		t.Errorf("bing: %q", v)
	}
	if v := get("m.youtube.com"); v == "" {
		t.Error("youtube missing")
	}
	if v := get("duckduckgo.com"); v != "" {
		t.Errorf("duckduckgo off but present: %q", v)
	}
	m.SetSafe("google", "")
	if v := get("www.google.it"); v != "" {
		t.Errorf("google off but present: %q", v)
	}
}
