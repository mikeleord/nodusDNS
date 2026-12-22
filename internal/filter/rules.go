package filter

// Rules that are not a plain list of domains to block: exceptions
// inside the lists (@@), wildcards and regular expressions, personal rules.
//
// Who wins, strongest first: personal exceptions, personal blocks and services,
// exceptions of the lists, blocks of the lists. So a list cannot unblock
// what the administrator has blocked by hand.

import (
	"errors"
	"regexp"
	"regexp/syntax"
	"slices"
	"strings"
)

const (
	maxPatterns  = 2000    // wildcards and regexes in total: they are tried at every query
	maxListAllow = 200_000 // exceptions of the lists
	maxRules     = 256 << 10
	chunkSize    = 200 // expressions merged into one: RE2 tries them all together
	chunkInst    = 20_000
	maxInst      = 5_000
)

type pattern struct {
	expr  string
	allow bool
	user  bool
	list  string // list name
	inst  int
}

// compilePattern: upper and lower case the same, it also matches in the middle of a name.
func compilePattern(expr string) (*regexp.Regexp, error) { return regexp.Compile("(?is)" + expr) }

// newPattern checks the expression. A rule from a list that matches
// any name is not accepted: it would turn off the Internet (or all blocks).
func newPattern(expr string, allow, user bool, list string) (pattern, bool) {
	re, err := compilePattern(expr)
	if err != nil {
		return pattern{}, false
	}
	if !user && re.MatchString("x7q2.test-nodusdns.invalid") && re.MatchString("k.zz9.test") {
		return pattern{}, false
	}
	st, err := syntax.Parse("(?is)"+expr, syntax.Perl)
	if err != nil {
		return pattern{}, false
	}
	prog, err := syntax.Compile(st.Simplify())
	if err != nil || len(prog.Inst) > maxInst {
		return pattern{}, false
	}
	return pattern{expr: expr, allow: allow, user: user, list: list, inst: len(prog.Inst)}, true
}

// regexFile: the content of regex.txt, read by dnsdist. Each line is
// "<tag> <expression>", with many rules merged into one: UA and UB are the
// personal exceptions and blocks, LA and LB those of the lists.
func regexFile(pats []pattern) []byte {
	var b strings.Builder
	for _, t := range []struct {
		tag         string
		user, allow bool
	}{{"UA", true, true}, {"UB", true, false}, {"LA", false, true}, {"LB", false, false}} {
		var cur []string
		inst := 0
		flush := func() {
			if len(cur) > 0 {
				b.WriteString(t.tag + " (?is).*(?:" + strings.Join(cur, "|") + ").*\n")
			}
			cur, inst = cur[:0], 0
		}
		for _, p := range pats {
			if p.user != t.user || p.allow != t.allow {
				continue
			}
			if len(cur) >= chunkSize || inst+p.inst > chunkInst {
				flush()
			}
			cur = append(cur, "(?:"+p.expr+")")
			inst += p.inst
		}
		flush()
	}
	return []byte(b.String())
}

// ---- personal rules ----

// Rules: the text of the personal rules, as it was written.
func (m *Manager) Rules() string { return m.st.Setting("rules", "") }

// SetRules saves the personal rules (AdBlock syntax, one per line);
// returns the lines not understood, which stay in the text but do not apply.
func (m *Manager) SetRules(text string) ([]string, error) {
	text = strings.ReplaceAll(text, "\r\n", "\n")
	if len(text) > maxRules {
		return nil, errors.New("too many rules: at most 256 kB")
	}
	_, _, _, bad := userRules(text)
	if err := m.st.SetSetting("rules", text); err != nil {
		return nil, err
	}
	m.RebuildAsync()
	return bad, nil
}

func userRules(text string) (block, allow []string, pats []pattern, bad []string) {
	for line := range strings.Lines(text) {
		x, res := parseLine(line, FormatAuto)
		if res == lineEmpty {
			continue
		}
		ok := res == lineOK
		if ok && x.expr != "" {
			var p pattern
			if p, ok = newPattern(x.expr, x.allow, true, ""); ok {
				if ok = len(pats) < maxPatterns; ok {
					pats = append(pats, p)
				}
			}
		} else if ok && x.allow {
			allow = append(allow, x.domain)
		} else if ok {
			block = append(append(block, x.domain), x.more...)
		}
		if !ok {
			bad = append(bad, strings.TrimSpace(line))
		}
	}
	return block, allow, pats, bad
}

// matching: the wildcard or regex rules that match d.
func (m *Manager) matching(d string) []pattern {
	var out []pattern
	for _, p := range m.patterns {
		if re, err := compilePattern(p.expr); err == nil && re.MatchString(d) {
			out = append(out, p)
		}
	}
	return out
}

func sortedKeys[V any](sets ...map[string]V) []string {
	var out []string
	for _, s := range sets {
		for k := range s {
			out = append(out, k)
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}
