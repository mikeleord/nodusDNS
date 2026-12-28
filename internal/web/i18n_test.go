package web

import (
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"

	"nodusdns/internal/crowdsec"
	"nodusdns/internal/devices"
	"nodusdns/internal/filter"
	"nodusdns/internal/i18n"
	"nodusdns/internal/modules/resources"
	"nodusdns/internal/plugins"
)

// Messages that come from other packages and end up in the pages.
var extraKeys = []string{
	"it is the last administrator",
	"the password must be at least 10 characters long",
	"the password cannot be the same as the username",
	"the username must be 2 to 64 characters long",
	"use only letters, numbers and . - _ @ in the username",
	filter.ErrLimit.Error(),
	filter.ErrMemory.Error(),
	"thresholds go from 0 to 10000 per second",
	"at least one threshold is needed; to block nobody, turn the switch off",
	"the duration goes from 1 to 1440 minutes",
	"long block from the 2nd to the 20th block (0 = never), from 1 to 720 hours",
	"invalid address",
	"unknown label",
	"invalid choice",
	"the Recursor is not ready",
	crowdsec.ErrURL.Error(),
	crowdsec.ErrKey.Error(),
	crowdsec.ErrNewKey.Error(),
	crowdsec.ErrRefused.Error(),
	crowdsec.ErrDown.Error(),
	crowdsec.ErrAnswer.Error(),
	crowdsec.ErrRun.Error(),
	filter.ErrDDNSName.Error(),
	filter.ErrDDNSMany.Error(),
	filter.ErrDDNSAddrs.Error(),
	filter.ErrDDNSNone.Error(),
	devices.ErrIDAddrs.Error(),
	"before update",
}

var (
	tplKey = regexp.MustCompile("[{(]-?\\s*t\\s+(`[^`]*`|\"(?:[^\"\\\\]|\\\\.)*\")")
	goLit  = regexp.MustCompile("\"(?:[^\"\\\\]|\\\\.)*\"|`[^`]*`")
	goCall = regexp.MustCompile(`\b(back|deny|applyTo|applyOrUndo|i18n\.N|fail)\(|Error: `)
	goMsg  = regexp.MustCompile(`\bmsg :?= `)
	goMap  = regexp.MustCompile(`(?s)\b(titles|roleNames) = map\[string\]string\{(.*?)\n\n`)
	mapVal = regexp.MustCompile(`:\s*("[^"]*")`)
	// i18n.M("…"), i18n.N("…") and the line("…") of the report
	alertKey = regexp.MustCompile("(?:i18n\\.[MN]|\\bline)\\((\"(?:[^\"\\\\]|\\\\.)*\")")
	letters  = regexp.MustCompile(`[A-Za-zÀ-ÿ]`)
)

func addKey(keys map[string]bool, k string) {
	k = strings.Join(strings.Fields(k), " ")
	if k != "" && letters.MatchString(k) && !strings.HasPrefix(k, "/") {
		keys[k] = true
	}
}

func unquote(s string) string {
	if strings.HasPrefix(s, "`") {
		return strings.Trim(s, "`")
	}
	u, err := strconv.Unquote(s)
	if err != nil {
		return s
	}
	return u
}

// callSpan: the text between the parenthesis opening at start and the one closing it.
func callSpan(s string, start int) string {
	d := 1
	for i := start; i < len(s); i++ {
		switch s[i] {
		case '(':
			d++
		case ')':
			if d--; d == 0 {
				return s[start:i]
			}
		case '\n':
			if d == 1 && strings.HasSuffix(strings.TrimSpace(s[start:i]), "}") {
				return s[start:i]
			}
		}
	}
	return s[start:]
}

// uiKeys collects the Community texts to translate: templates, messages
// of the Go code of this package and texts of app.js.
func uiKeys(t *testing.T) []string {
	keys := map[string]bool{}
	tpls, _ := filepath.Glob("templates/*.html")
	for _, f := range tpls {
		b, _ := os.ReadFile(f)
		for _, m := range tplKey.FindAllStringSubmatch(string(b), -1) {
			addKey(keys, unquote(m[1]))
		}
	}
	gos, _ := filepath.Glob("*.go")
	for _, f := range gos {
		b, _ := os.ReadFile(f)
		s := string(b)
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		for _, loc := range goCall.FindAllStringIndex(s, -1) {
			span := callSpan(s, loc[1])
			if strings.HasSuffix(s[loc[0]:loc[1]], "Error: ") {
				span = s[loc[1] : loc[1]+strings.IndexAny(s[loc[1]:], "}\n")]
			}
			for _, l := range goLit.FindAllString(span, -1) {
				addKey(keys, unquote(l))
			}
		}
		for _, loc := range goMsg.FindAllStringIndex(s, -1) {
			line := s[loc[1] : loc[1]+strings.IndexByte(s[loc[1]:], '\n')]
			for _, l := range goLit.FindAllString(line, -1) {
				addKey(keys, unquote(l))
			}
		}
		for _, m := range goMap.FindAllStringSubmatch(s, -1) {
			for _, v := range mapVal.FindAllStringSubmatch(m[2], -1) {
				addKey(keys, unquote(v[1]))
			}
		}
	}
	// alerts and report: written by other packages in the chosen language
	for _, f := range []string{"../notify/kinds.go", "../report/report.go", "../watch/watch.go", "../devices/devices.go", "../health/health.go"} {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		found := 0
		for _, m := range alertKey.FindAllStringSubmatch(string(b), -1) {
			if k := unquote(m[1]); k != "" {
				addKey(keys, k)
			}
			found++
		}
		if found == 0 {
			t.Errorf("%s: no alert text found", f)
		}
	}
	addKey(keys, "never")
	addKey(keys, "%s ago")
	for _, k := range jsKeys() {
		addKey(keys, k)
	}
	for _, k := range extraKeys {
		addKey(keys, k)
	}
	for _, k := range resources.Texts { // tile of the official module
		addKey(keys, k)
	}
	for _, k := range filter.GroupNames { // groups of the services page
		addKey(keys, k)
	}
	for _, k := range plugins.PermNames {
		addKey(keys, k)
	}
	// edition name, the same in every language
	delete(keys, "Community")
	out := make([]string, 0, len(keys))
	for k := range keys {
		out = append(out, k)
	}
	sort.Strings(out)
	if len(out) < 400 {
		t.Fatalf("only %d texts found: the key collection does not work", len(out))
	}
	return out
}

// TestTranslations: Italian and Romanian cover all the Community texts.
// ND_KEYS=file.json writes the list of keys (for translators).
func TestTranslations(t *testing.T) {
	keys := uiKeys(t)
	if f := os.Getenv("ND_KEYS"); f != "" {
		b, _ := json.MarshalIndent(keys, "", " ")
		os.WriteFile(f, b, 0o644)
	}
	for _, l := range []string{"it", "ro"} {
		if miss := i18n.Missing(l, keys); len(miss) > 0 {
			t.Errorf("%s: %d texts without translation, for example %q", l, len(miss), miss[:min(len(miss), 5)])
		}
	}
}
