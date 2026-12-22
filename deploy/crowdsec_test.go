package deploy

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// The networks written by nodusDNS end up in the parser whitelist and
// in the "nodusdns" allowlist; removed ones go away, odd lines do not.
func TestCrowdSecAllowlist(t *testing.T) {
	dir := t.TempDir()
	write := func(name, body string, mode os.FileMode) {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), mode); err != nil {
			t.Fatal(err)
		}
	}
	// fake cscli and systemctl: they record the calls; the allowlist does not exist until
	// it is created
	write("cscli", `#!/bin/sh
echo "cscli $*" >> "`+dir+`/calls"
case "$2" in
inspect) [ -f "`+dir+`/created" ] ;;
create) touch "`+dir+`/created" ;;
esac
`, 0o755)
	write("systemctl", "#!/bin/sh\necho \"systemctl $*\" >> \""+dir+"/calls\"\n", 0o755)
	run := func() string {
		os.Remove(filepath.Join(dir, "calls"))
		cmd := exec.Command("sh", "crowdsec/nodusdns-allowlist.sh")
		cmd.Env = append(os.Environ(), "PATH="+dir+":"+os.Getenv("PATH"),
			"NODUSDNS_ALLOWLIST="+filepath.Join(dir, "allow.txt"),
			"CROWDSEC_WHITELIST="+filepath.Join(dir, "wl", "nodusdns.yaml"),
			"NODUSDNS_ALLOWLIST_STATE="+filepath.Join(dir, "state", "prev"))
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("%v: %s", err, out)
		}
		b, _ := os.ReadFile(filepath.Join(dir, "calls"))
		return string(b)
	}
	wl := func() string { b, _ := os.ReadFile(filepath.Join(dir, "wl", "nodusdns.yaml")); return string(b) }

	write("allow.txt", "# comment\n127.0.0.0/8\n192.168.1.0/24\n79.1.2.3/32\nrm -rf /\n", 0o644)
	c := run()
	for _, want := range []string{"systemctl reload crowdsec\n", "cscli allowlists create nodusdns ", "cscli allowlists add nodusdns 127.0.0.0/8 192.168.1.0/24 79.1.2.3/32\n"} {
		if !strings.Contains(c, want) {
			t.Errorf("missing %q:\n%s", want, c)
		}
	}
	if w := wl(); !strings.Contains(w, "\n    - \"79.1.2.3/32\"\n") || strings.Contains(w, "rm") || strings.Contains(w, "comment") {
		t.Errorf("whitelist:\n%s", w)
	}

	// nothing new: no reload and no changes
	if c := run(); strings.Contains(c, "reload") || strings.Contains(c, " add ") || strings.Contains(c, " remove ") {
		t.Errorf("calls without changes:\n%s", c)
	}

	// the DDNS changes address
	write("allow.txt", "127.0.0.0/8\n192.168.1.0/24\n79.9.9.9/32\n", 0o644)
	c = run()
	if !strings.Contains(c, "cscli allowlists add nodusdns 79.9.9.9/32\n") || !strings.Contains(c, "cscli allowlists remove nodusdns 79.1.2.3/32\n") || !strings.Contains(c, "reload") {
		t.Errorf("address change:\n%s", c)
	}
	if strings.Contains(wl(), "79.1.2.3") {
		t.Errorf("old address still in the whitelist:\n%s", wl())
	}

	// without "cscli allowlists" (older CrowdSec) the whitelist is enough
	write("cscli", "#!/bin/sh\nexit 1\n", 0o755)
	write("allow.txt", "127.0.0.0/8\n", 0o644)
	if c := run(); !strings.Contains(c, "reload") || strings.Contains(c, "cscli") {
		t.Errorf("CrowdSec without allowlist:\n%s", c)
	}
}

func TestCrowdSecAllowlistUnit(t *testing.T) {
	b, err := os.ReadFile("crowdsec/nodusdns-crowdsec-allowlist.service")
	if err != nil {
		t.Fatal(err)
	}
	unit, _, _ := strings.Cut(string(b), "[Service]")
	if !strings.Contains(unit, "\nStartLimitIntervalSec=0\n") {
		t.Error("StartLimitIntervalSec=0 missing in [Unit]")
	}
	p, err := os.ReadFile("crowdsec/nodusdns-crowdsec-allowlist.path")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(p), "PathChanged=/var/lib/nodusdns/crowdsec-allowlist.txt\n") {
		t.Error("the .path unit watches the wrong file")
	}
}

// grokRe: the few grok expressions used by the parser, as Go regexps.
func grokRe(t *testing.T, p string) *regexp.Regexp {
	t.Helper()
	re := regexp.QuoteMeta(p)
	re = regexp.MustCompile(`%\\\{(\w+)(?::(\w+))?\\\}`).ReplaceAllStringFunc(re, func(m string) string {
		g := regexp.MustCompile(`%\\\{(\w+)(?::(\w+))?\\\}`).FindStringSubmatch(m)
		body := map[string]string{"DATA": `.*?`, "IP": `[0-9A-Fa-f.:]+`, "INT": `[+-]?\d+`, "NOTSPACE": `\S+`, "WORD": `\w+`}[g[1]]
		if body == "" {
			t.Fatalf("unknown grok %s", g[1])
		}
		if g[2] != "" {
			return "(?P<" + g[2] + ">" + body + ")"
		}
		return body
	})
	return regexp.MustCompile(re)
}

// The lines that nodusDNS and dnsdist really write (the same format is
// checked in internal/web and internal/filter) go through the parser, and the
// fields used by the scenarios are there.
func TestCrowdSecParser(t *testing.T) {
	b, err := os.ReadFile("crowdsec/nodusdns-logs.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var res []*regexp.Regexp
	for _, m := range regexp.MustCompile(`(?m)^\s+pattern: '(.*)'$`).FindAllStringSubmatch(string(b), -1) {
		res = append(res, grokRe(t, m[1]))
	}
	if len(res) != 3 {
		t.Fatalf("%d expressions in the parser", len(res))
	}
	lines := map[string]map[string]string{
		"2026/12/15 21:48:11 nodusdns: login failed ip=203.0.113.5 reason=password":                                                                                                   {"source_ip": "203.0.113.5", "reason": "password"},
		"2026/12/15 21:48:11 nodusdns: login blocked ip=2001:db8::5 duration=86400 count=3 repeat=1 crowdsec=1":                                                                       {"source_ip": "2001:db8::5", "repeat": "1", "crowdsec": "1"},
		`msg="nodusdns: dns blocked ip=203.0.113.9 network=203.0.113.9/32 reason=queries duration=600 action=rejected count=2 repeat=1 crowdsec=1" subsystem="lua-message" level="0"`: {"source_ip": "203.0.113.9", "action": "rejected", "repeat": "1", "crowdsec": "1"},
		`msg="nodusdns: dns blocked ip=2001:db8:1:2:: network=2001:db8:1:2::/64 reason=id-nxdomain duration=300 action=slowed count=0 repeat=0 crowdsec=0"`:                           {"source_ip": "2001:db8:1:2::", "action": "slowed"},
	}
	for line, want := range lines {
		var got map[string]string
		for _, re := range res {
			if m := re.FindStringSubmatch(line); m != nil {
				got = map[string]string{}
				for i, n := range re.SubexpNames() {
					if n != "" {
						got[n] = m[i]
					}
				}
				break
			}
		}
		if got == nil {
			t.Errorf("unrecognised line: %s", line)
			continue
		}
		for k, v := range want {
			if got[k] != v {
				t.Errorf("%s: %s=%q, want %q", line, k, got[k], v)
			}
		}
	}
	// the fields in the scenarios exist in the parser
	for _, f := range []string{"nodusdns-login-repeat.yaml", "nodusdns-dns-repeat.yaml"} {
		s, err := os.ReadFile("crowdsec/" + f)
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range regexp.MustCompile(`evt\.Parsed\.(\w+)`).FindAllStringSubmatch(string(s), -1) {
			if !strings.Contains(string(b), ":"+m[1]+"}") {
				t.Errorf("%s: field %s missing in the parser", f, m[1])
			}
		}
		if !strings.Contains(string(s), "evt.Parsed.crowdsec == '1'") || !strings.Contains(string(s), "evt.Parsed.repeat == '1'") {
			t.Errorf("%s: must trigger only with repeat=1 and crowdsec=1", f)
		}
	}
}

// The CrowdSec procedure is written twice, in the README of the folder and in the
// panel manual: the commands must be the same, in the same order.
func TestCrowdSecProcedure(t *testing.T) {
	blocks := func(file, from, to string) []string {
		b, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		_, s, ok1 := strings.Cut(string(b), from)
		s, _, ok2 := strings.Cut(s, to)
		if !ok1 || !ok2 {
			t.Fatalf("%s: procedure not found", file)
		}
		var out []string
		for i, p := range strings.Split(s, "```") {
			if i%2 == 1 {
				out = append(out, strings.TrimSpace(strings.ReplaceAll(p, "\n   ", "\n")))
			}
		}
		return out
	}
	readme := blocks("crowdsec/README.md", "\n## Procedure\n", "\n## Uninstall\n")
	if len(readme) < 7 {
		t.Fatalf("only %d blocks in the README", len(readme))
	}
	for lang, end := range map[string]string{"en": "**Banned right now.**", "it": "**Bannati adesso.**", "ro": "**Blocați acum.**"} {
		start := map[string]string{"en": "**Procedure.**", "it": "**Procedura.**", "ro": "**Procedura.**"}[lang]
		man := blocks("../internal/manual/"+lang+"/08-settings.md", start, end)
		if !slices.Equal(man, readme) {
			t.Errorf("%s: the commands differ from the README:\n%q\n%q", lang, man, readme)
		}
	}
	all := strings.Join(readme, "\n")
	if repo, apt := strings.Index(all, "install.crowdsec.net"), strings.Index(all, "apt install"); repo < 0 || repo > apt {
		t.Error("the CrowdSec repository must be added before any apt install")
	}
}
