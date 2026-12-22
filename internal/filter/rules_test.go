package filter

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"nodusdns/internal/cdb"
)

func parseAll(in, format string) (block, allow, expr []string, n, skipped int) {
	n, skipped, _ = ParseList(strings.NewReader(in), format, Sink{
		Block:   func(d string) { block = append(block, d) },
		Allow:   func(d string) bool { allow = append(allow, d); return true },
		Pattern: func(e string, _ bool) bool { expr = append(expr, e); return true },
	})
	return
}

func TestFormats(t *testing.T) {
	in := `[Adblock Plus 2.0]
! comment
0.0.0.0 h1.example h2.example # trailing
only.example
||ad.example^
@@||ok.example^$important
||x.example^$client=1.2.3.4
||ads*.example^
|exact.example^
/^ad[0-9]+\./
/^https?:\/\/ads\//
/banner/*
192.168.1.1 nas.example
`
	for _, c := range []struct {
		format, block, allow string
		expr, n, skipped     int
	}{
		{FormatAuto, "h1.example h2.example only.example ad.example", "ok.example", 3, 8, 4},
		{FormatHosts, "h1.example h2.example", "", 0, 2, 10},
		{FormatDomains, "only.example", "", 0, 1, 10},
		{FormatAdblock, "only.example ad.example", "ok.example", 3, 6, 5},
	} {
		b, a, e, n, sk := parseAll(in, c.format)
		if strings.Join(b, " ") != c.block || strings.Join(a, " ") != c.allow || len(e) != c.expr || n != c.n || sk != c.skipped {
			t.Errorf("%q: %v %v %v n=%d skipped=%d", c.format, b, a, e, n, sk)
		}
	}
	b, _, e, n, sk := parseAll("# pi-hole\n(^|\\.)ads?\\.\n[0-9]+-track\\.\n/slash/\n(?<n>x)\n", FormatRegex)
	if len(b) != 0 || len(e) != 3 || n != 3 || sk != 1 || e[2] != "slash" {
		t.Errorf("regex: %v %v %d %d", b, e, n, sk)
	}
}

func TestWildcards(t *testing.T) {
	for _, c := range []struct {
		rule, yes, no string
	}{
		{"||ads*.example.com^", "ads1.example.com x.ADS-a.example.com", "example.com myads.example.com ads1.example.com.it"},
		{"|only.example.com^", "only.example.com", "x.only.example.com"},
		{"||ads.*", "ads.example.it a.ads.b", "bads.example"},
	} {
		x, res := parseLine(c.rule, FormatAuto)
		p, ok := newPattern(x.expr, false, false, "l")
		if res != lineOK || !ok {
			t.Fatalf("%s: not accepted", c.rule)
		}
		// the same form dnsdist reads
		re := regexp.MustCompile("^(?:" + strings.TrimSpace(strings.TrimPrefix(string(regexFile([]pattern{p})), "LB ")) + ")$")
		for _, d := range strings.Fields(c.yes) {
			if !re.MatchString(d) {
				t.Errorf("%s does not match %s", c.rule, d)
			}
		}
		for _, d := range strings.Fields(c.no) {
			if re.MatchString(d) {
				t.Errorf("%s matches %s", c.rule, d)
			}
		}
	}
	for _, bad := range []string{"||*^", "||a*^", "*", "||*.*^"} {
		if x, res := parseLine(bad, FormatAuto); res == lineOK {
			t.Errorf("%s accepted: %+v", bad, x)
		}
	}
	if _, ok := newPattern(".*", false, false, "l"); ok {
		t.Error("a list can block everything")
	}
	if _, ok := newPattern(".*", false, true, ""); !ok {
		t.Error("personal rule .* refused")
	}
	if _, ok := newPattern("(a", false, true, ""); ok {
		t.Error("broken expression accepted")
	}
}

// Who wins: personal exceptions, personal blocks, exceptions of the lists, lists.
func TestPrecedence(t *testing.T) {
	m, st := newTest(t, "||ads.example^\n||track*.example^\n", "@@||ok.ads.example^\n@@||my.example^\n@@/^track9/\n")
	if _, err := m.SetRules("! test\n||my.example^\n@@||always.ads.example^\n/^zz[0-9]+\\./\nbroken line\n"); err != nil {
		t.Fatal(err)
	}
	if err := m.Rebuild(false); err != nil {
		t.Fatal(err)
	}
	for d, want := range map[string]bool{
		"x.ads.example": true, "ok.ads.example": false, "always.ads.example": false,
		"my.example": true, "track1.example": true, "track9.example": false, "zz12.example": true, "zz.example": false,
	} {
		if r := m.Check(d); r.Blocked != want {
			t.Errorf("%s: %+v", d, r)
		}
	}
	for f, d := range map[string]string{"hard.cdb": "my.example", "list_allow.cdb": "ok.ads.example", "allow.cdb": "always.ads.example", "block.cdb": "ads.example"} {
		if ok, _ := cdb.Lookup(filepath.Join(m.dir, f), d); !ok {
			t.Errorf("%s missing in %s", d, f)
		}
	}
	b, _ := os.ReadFile(filepath.Join(m.dir, "regex.txt"))
	if n := strings.Count(string(b), "\n"); n != 3 || !strings.HasPrefix(string(b), "UB (?is)") {
		t.Errorf("regex.txt: %q", b)
	}
	if bad, _ := m.SetRules("||a b^"); len(bad) != 1 {
		t.Errorf("wrong lines: %v", bad)
	}
	// the wrong format prevents the list from being read
	src, _ := st.Sources()
	st.SetSourceFormat(src[0].ID, FormatHosts)
	m.Rebuild(false)
	if src, _ = st.Sources(); src[0].Skipped != 2 || src[0].Domains != 0 {
		t.Errorf("hosts format: %+v", src[0])
	}
}

func TestPauseAndPage(t *testing.T) {
	m, st := newTest(t)
	read := func() string { b, _ := os.ReadFile(filepath.Join(m.dir, "block_mode")); return string(b) }
	if m.Pause(7) == nil {
		t.Error("any duration accepted")
	}
	if err := m.Pause(5); err != nil || !strings.Contains(read(), "\npause=") || time.Until(m.PausedUntil()) > 5*time.Minute {
		t.Errorf("pause: %v %q", err, read())
	}
	if m.Pause(0); strings.Contains(read(), "pause=") || !m.PausedUntil().IsZero() {
		t.Errorf("resumed: %q", read())
	}
	if m.SetMode(ModePage) == nil {
		t.Error("block page without address")
	}
	m.PageAddr = "10.0.0.5"
	if err := m.SetMode(ModePage); err != nil || read() != "page\ncname=1\nrebind=1\nip4=10.0.0.5\n" {
		t.Errorf("%v %q", err, read())
	}
	if m.SetPageIPs("10.0.0.6 10.0.0.7") == nil || m.SetPageIPs("hello") == nil {
		t.Error("wrong addresses accepted")
	}
	if err := m.SetPageIPs("10.0.0.6, fd00::6"); err != nil || !strings.HasSuffix(read(), "ip4=10.0.0.6\nip6=fd00::6\n") {
		t.Errorf("%v %q", err, read())
	}
	st.SetSetting("update_hours", "72")
	if m.Interval() != 72*time.Hour || m.SetInterval(5) == nil || m.SetInterval(0) != nil || m.Interval() != 0 {
		t.Error("interval")
	}
}
