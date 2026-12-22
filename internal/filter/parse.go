package filter

import (
	"bufio"
	"io"
	"regexp"
	"strings"
)

// NormDomain puts a domain in canonical form (lower case, without final
// dot) and tells whether it is valid. It also accepts "*.domain".
func NormDomain(s string) (string, bool) {
	s = strings.ToLower(strings.TrimSpace(s))
	s = strings.TrimPrefix(s, "*.")
	s = strings.TrimSuffix(s, ".")
	if len(s) == 0 || len(s) > 253 || !strings.Contains(s, ".") {
		return "", false
	}
	for _, label := range strings.Split(s, ".") {
		if len(label) == 0 || len(label) > 63 {
			return "", false
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
				return "", false
			}
		}
	}
	return s, true
}

// Formats of a list, chosen when it is added.
const (
	FormatAuto    = ""        // each line for what it is
	FormatHosts   = "hosts"   // 0.0.0.0 domain
	FormatDomains = "domains" // one domain per line
	FormatAdblock = "adblock" // ||domain^, @@, wildcards, /regex/
	FormatRegex   = "regex"   // one regular expression per line (as in Pi-hole)
)

// ValidFormat tells whether f is one of the formats.
func ValidFormat(f string) bool {
	switch f {
	case FormatAuto, FormatHosts, FormatDomains, FormatAdblock, FormatRegex:
		return true
	}
	return false
}

// Sink receives the rules of a list. Allow and Pattern may be missing (in the
// second reading only the domains to block are needed).
type Sink struct {
	Block   func(d string)
	Allow   func(d string) bool                // false = not accepted
	Pattern func(expr string, allow bool) bool // wildcards and regexes; false = not accepted
}

// ParseList reads a list and passes the rules to k (each domain also applies to
// its subdomains). n = rules understood, skipped = lines ignored: paths, browser
// rules, unknown modifiers, lines of another format.
func ParseList(r io.Reader, format string, k Sink) (n, skipped int, err error) {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	for sc.Scan() {
		x, res := parseLine(sc.Text(), format)
		switch {
		case res == lineEmpty:
			continue
		case res == lineBad:
			skipped++
			continue
		case x.expr != "":
			if k.Pattern != nil && !k.Pattern(x.expr, x.allow) {
				skipped++
				continue
			}
		case x.allow:
			if k.Allow != nil && !k.Allow(x.domain) {
				skipped++
				continue
			}
		default:
			k.Block(x.domain)
			for _, d := range x.more {
				k.Block(d)
			}
			n += len(x.more)
		}
		n++
	}
	return n, skipped, sc.Err()
}

// rule: a domain (with its subdomains) or an expression.
type rule struct {
	domain string
	more   []string // other names on the same line of a hosts file
	expr   string
	allow  bool
}

const (
	lineOK    = iota
	lineEmpty // empty or comment
	lineBad
)

func parseLine(line, format string) (x rule, res int) {
	line = strings.TrimSpace(line)
	if line == "" || line[0] == '#' || line[0] == '!' || line[0] == '[' && (format != FormatRegex || strings.HasPrefix(line, "[Adblock")) {
		return x, lineEmpty
	}
	// trailing comment: only after a space. "site.com##.banner" is a
	// browser rule, not a block of site.com: it must be ignored
	if i := strings.Index(strings.ReplaceAll(line, "\t", " "), " #"); i > 0 {
		line = strings.TrimSpace(line[:i])
	}
	if format == FormatRegex {
		if len(line) > 2 && line[0] == '/' && line[len(line)-1] == '/' {
			line = line[1 : len(line)-1]
		}
		return exprRule(line, false)
	}
	if f := strings.Fields(line); len(f) > 1 {
		if format != FormatAuto && format != FormatHosts || f[0] != "0.0.0.0" && f[0] != "127.0.0.1" && f[0] != "::" && f[0] != "::1" {
			return x, lineBad
		}
		for _, h := range f[1:] {
			d, ok := NormDomain(h)
			if !ok || d == "localhost.localdomain" {
				continue
			}
			if x.domain == "" {
				x.domain = d
			} else {
				x.more = append(x.more, d)
			}
		}
		if x.domain == "" {
			return x, lineBad
		}
		return x, lineOK
	}
	if format == FormatHosts {
		return x, lineBad
	}
	if format == FormatDomains {
		return domainRule(strings.TrimPrefix(line, "."), false)
	}
	return adblockRule(line)
}

func domainRule(s string, allow bool) (rule, int) {
	d, ok := NormDomain(s)
	if !ok || d == "localhost.localdomain" {
		return rule{}, lineBad
	}
	return rule{domain: d, allow: allow}, lineOK
}

// adblockRule: AdBlock/AdGuard syntax for DNS.
func adblockRule(s string) (rule, int) {
	s, allow := strings.CutPrefix(s, "@@")
	if strings.HasPrefix(s, "/") {
		// the $ can be part of the expression: the modifiers come after the last /
		i := strings.LastIndexByte(s, '/')
		mods, has := strings.CutPrefix(s[i+1:], "$")
		if i < 2 || !has && mods != "" || has && !okModifiers(mods, allow) {
			return rule{}, lineBad
		}
		return exprRule(s[1:i], allow)
	}
	s, mods, has := strings.Cut(s, "$")
	if has && !okModifiers(mods, allow) {
		return rule{}, lineBad
	}
	exact := false
	if t, ok := strings.CutPrefix(s, "||"); ok {
		s = t
	} else if t, ok := strings.CutPrefix(s, "|"); ok {
		s, exact = t, true
	}
	if t, ok := strings.CutSuffix(s, "^"); ok {
		s = t
	} else {
		s = strings.TrimSuffix(s, "|")
	}
	if !exact && !strings.Contains(strings.TrimPrefix(s, "*."), "*") {
		return domainRule(s, allow)
	}
	// wildcard: with a letter instead of * it must still be a valid name
	s = strings.ToLower(s)
	if _, ok := NormDomain(strings.ReplaceAll(s, "*", "a")); !ok || len(strings.Trim(strings.ReplaceAll(s, "*", ""), ".-")) < 3 {
		return rule{}, lineBad
	}
	start := `(?:^|\.)`
	if exact {
		start = "^"
	}
	return rule{expr: start + strings.ReplaceAll(regexp.QuoteMeta(s), `\*`, ".*") + "$", allow: allow}, lineOK
}

// exprRule checks a regular expression. It must suit both Go and
// the RE2 library of dnsdist: same syntax, except named groups.
// With a / inside it is about page addresses, not domains.
func exprRule(s string, allow bool) (rule, int) {
	if s == "" || len(s) > 1000 || strings.Contains(s, "/") || strings.Contains(s, "(?P") || strings.Contains(s, "(?<") {
		return rule{}, lineBad
	}
	for i := 0; i < len(s); i++ {
		if s[i] < ' ' || s[i] > '~' {
			return rule{}, lineBad
		}
	}
	return rule{expr: s, allow: allow}, lineOK
}

// okModifiers: the modifiers nodusDNS understands. An exception accepts only
// $important.
func okModifiers(mods string, allow bool) bool {
	if allow {
		return strings.EqualFold(strings.TrimSpace(mods), "important")
	}
	return blockModifiers(mods)
}

// blockModifiers tells whether a "||domain^$..." rule is a block like the
// others. $dnsrewrite counts as a block (with our block answer) only
// if it leads to an empty answer, an error or the AdGuard block
// page: towards another address or name (e.g. Google safe search)
// blocking the domain would be wrong.
func blockModifiers(mods string) bool {
	for _, m := range strings.Split(mods, ",") {
		k, v, _ := strings.Cut(strings.ToLower(strings.TrimSpace(m)), "=")
		switch k {
		case "important":
		case "dnsrewrite":
			switch v {
			case "", "0.0.0.0", "::", "127.0.0.1", "::1", "nxdomain", "refused", "noerror",
				"nxdomain;;", "refused;;", "noerror;;", "noerror;a;0.0.0.0", "noerror;aaaa;::",
				"ad-block.dns.adguard.com", "noerror;cname;ad-block.dns.adguard.com":
			default:
				return false
			}
		default:
			return false
		}
	}
	return true
}
