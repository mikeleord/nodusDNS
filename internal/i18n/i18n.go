// Package i18n: translations of the interface.
//
// The source language is English: the texts in the code and in the templates are
// in English and act as keys. Every other language is a JSON file
//
//	{"code": "it", "name": "Italiano", "texts": {"Settings": "Impostazioni", ...}}
//
// embedded from languages/*.json, or added from an external folder
// (LoadDir): so a plugin (language pack) will be able to bring more. Keys
// may contain %s and %d: "User %s created." also translates
// "User mark created.". A key without a translation stays in English.
//
// A key may end with a context, "#" and lowercase letters ("on#f", "Remove#alt"):
// it tells apart texts that are the same in English but not in other languages
// (gender, number, a different word). The context is never shown.
package i18n

import (
	"embed"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
)

// Base: the language of the original texts.
const Base = "en"

// Default: the default language, when the user, the cookie and the browser do not
// name an available one.
const Default = "en"

//go:embed languages/*.json
var embedded embed.FS

// Pack: a language file.
type Pack struct {
	Code  string            `json:"code"`
	Name  string            `json:"name"`
	Texts map[string]string `json:"texts"`
}

type pattern struct {
	re  *regexp.Regexp
	out string // translation with %s in place of the values
}

type catalog struct {
	name     string
	texts    map[string]string
	patterns []pattern
}

var (
	mu    sync.RWMutex
	cats  = map[string]*catalog{Base: {name: "English", texts: map[string]string{}}}
	ctxR  = regexp.MustCompile(`#[a-z][a-z-]*$`)
	codeR = regexp.MustCompile(`^[a-z]{2}(-[a-z]{2})?$`)
)

func init() {
	ents, _ := embedded.ReadDir("languages")
	for _, e := range ents {
		b, _ := embedded.ReadFile("languages/" + e.Name())
		if err := Add(b); err != nil {
			panic("i18n: " + e.Name() + ": " + err.Error())
		}
	}
}

var verb = regexp.MustCompile(`%[sd]`)

// Add adds (or replaces) a language from a JSON file.
func Add(b []byte) error {
	var p Pack
	if err := json.Unmarshal(b, &p); err != nil {
		return err
	}
	if !codeR.MatchString(p.Code) || p.Code == Base {
		return fmt.Errorf("invalid language code %q", p.Code)
	}
	c := &catalog{name: p.Name, texts: map[string]string{}}
	for k, v := range p.Texts {
		if v == "" {
			continue
		}
		if verb.MatchString(k) {
			if strings.Count(k, "%") != strings.Count(v, "%") {
				return fmt.Errorf("%q: the translation must have the same %%s", k)
			}
			parts := verb.Split(k, -1)
			for i := range parts {
				parts[i] = regexp.QuoteMeta(parts[i])
			}
			re := regexp.MustCompile("^" + strings.Join(parts, "(.+?)") + "$")
			c.patterns = append(c.patterns, pattern{re: re, out: verb.ReplaceAllString(v, "%s")})
		}
		c.texts[k] = v
	}
	// longest patterns first (more precise)
	sort.Slice(c.patterns, func(i, j int) bool { return len(c.patterns[i].re.String()) > len(c.patterns[j].re.String()) })
	mu.Lock()
	cats[p.Code] = c
	mu.Unlock()
	return nil
}

// LoadDir adds the *.json files of a folder (external language packs).
func LoadDir(dir string) error {
	files, _ := filepath.Glob(filepath.Join(dir, "*.json"))
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			return err
		}
		if err := Add(b); err != nil {
			return fmt.Errorf("%s: %w", filepath.Base(f), err)
		}
	}
	return nil
}

// Lang: an available language.
type Lang struct{ Code, Name string }

// Langs: the available languages, the default one first.
func Langs() []Lang {
	mu.RLock()
	defer mu.RUnlock()
	var out []Lang
	for code, c := range cats {
		out = append(out, Lang{code, c.name})
	}
	sort.Slice(out, func(i, j int) bool {
		if (out[i].Code == Default) != (out[j].Code == Default) {
			return out[i].Code == Default
		}
		return out[i].Code < out[j].Code
	})
	return out
}

// Fallback: the default language if present, otherwise the one of the original texts.
func Fallback() string {
	if Has(Default) {
		return Default
	}
	return Base
}

// Has: the language exists.
func Has(code string) bool {
	mu.RLock()
	defer mu.RUnlock()
	return cats[code] != nil
}

// Match: the first available language among those of the Accept-Language header.
func Match(accept string) string {
	type q struct {
		code string
		w    float64
	}
	var list []q
	for _, part := range strings.Split(accept, ",") {
		f := strings.Split(strings.TrimSpace(part), ";")
		code := strings.ToLower(strings.TrimSpace(f[0]))
		w := 1.0
		for _, p := range f[1:] {
			fmt.Sscanf(strings.TrimSpace(p), "q=%g", &w)
		}
		if code != "" {
			list = append(list, q{code, w})
		}
	}
	sort.SliceStable(list, func(i, j int) bool { return list[i].w > list[j].w })
	for _, x := range list {
		if Has(x.code) {
			return x.code
		}
		if i := strings.IndexByte(x.code, '-'); i > 0 && Has(x.code[:i]) {
			return x.code[:i]
		}
	}
	return Fallback()
}

// T translates key into language lang; with args, key is a format (fmt.Sprintf).
func T(lang, key string, args ...any) string {
	out := tr(lang, key, 0)
	if len(args) > 0 {
		return fmt.Sprintf(out, args...)
	}
	return out
}

// plain: the key without its context ("on#f" -> "on").
func plain(s string) string {
	if loc := ctxR.FindStringIndex(s); loc != nil && loc[0] > 0 {
		return s[:loc[0]]
	}
	return s
}

func tr(lang, s string, depth int) string {
	if lang == Base || s == "" || depth > 3 {
		return plain(s)
	}
	mu.RLock()
	c := cats[lang]
	mu.RUnlock()
	if c == nil {
		return plain(s)
	}
	if v, ok := c.texts[s]; ok {
		return v
	}
	// surrounding spaces: the middle is translated
	if t := strings.TrimSpace(s); t != s && t != "" {
		i := strings.Index(s, t)
		return s[:i] + tr(lang, t, depth) + s[i+len(t):]
	}
	for _, p := range c.patterns {
		if m := p.re.FindStringSubmatch(s); m != nil {
			args := make([]any, len(m)-1)
			for i, v := range m[1:] {
				args[i] = tr(lang, v, depth+1) // the values may be texts
			}
			return fmt.Sprintf(p.out, args...)
		}
	}
	// "Error: <message>": prefix and message translated separately
	if i := strings.Index(s, ": "); i > 0 && i < 40 {
		if head, ok := c.texts[s[:i+1]]; ok {
			return head + " " + tr(lang, s[i+2:], depth+1)
		}
	}
	return plain(s)
}

// Missing: the keys in keys that have no translation in lang (for tests).
func Missing(lang string, keys []string) []string {
	mu.RLock()
	c := cats[lang]
	mu.RUnlock()
	var out []string
	for _, k := range keys {
		if c == nil {
			out = append(out, k)
			continue
		}
		if _, ok := c.texts[k]; ok {
			continue
		}
		if tr(lang, k, 0) == plain(k) {
			out = append(out, k)
		}
	}
	return out
}

// N marks a text to translate that is shown later (with t in the
// templates or with T): it does not translate, it helps whoever collects the keys.
func N(s string) string { return s }
