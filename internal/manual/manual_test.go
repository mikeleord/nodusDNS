package manual

import (
	"regexp"
	"strings"
	"testing"
)

func TestParse(t *testing.T) {
	c, err := parse("# T\n\nIntro **b** `a<b`\ncontinues.\n\n## Café's\n- one\n  two\n- [x](/blocklist)\n\n1. a\n2. b\n\n```\nc\n```\n3. d\n\n| A | B |\n|---|---|\n| 1 | `2` |\n\n```\n<x>\n```\n> note <script>\n", nil)
	if err != nil {
		t.Fatal(err)
	}
	b := string(c.Body)
	for _, w := range []string{"<p>Intro <b>b</b> <code>a&lt;b</code> continues.</p>", `<h2 id="cafe-s">`, "<li>one two</li>",
		`<a href="/blocklist">x</a>`, "<ol>\n<li>a</li>\n<li>b</li>\n</ol>", "<ol start=\"3\">\n<li>d</li>", "<td>1</td><td><code>2</code></td>", "<pre>&lt;x&gt;</pre>", "note &lt;script&gt;"} {
		if !strings.Contains(b, w) {
			t.Errorf("missing %q in:\n%s", w, b)
		}
	}
	if _, err := parse("# T\n\nx\n\n```\nopen", nil); err == nil {
		t.Error("open block accepted")
	}
}

// Every chapter can be read in every language and the cross references lead to headings that
// exist. The translations have the same chapters, headings and commands.
func TestChapters(t *testing.T) {
	if _, lang, _ := Load("xx"); lang != Default {
		t.Fatalf("unknown language: %s", lang)
	}
	base, _, err := Load(Base)
	if err != nil || len(base) < 9 {
		t.Fatalf("%d chapters, error %v", len(base), err)
	}
	ok := map[string]bool{}
	for _, c := range base {
		ok["/manual/"+c.Slug] = true
		for _, id := range c.ids {
			ok["/manual/"+c.Slug+"#"+id] = true
		}
	}
	href := regexp.MustCompile(`href="((?:/manual/|#)[^"]*)"`)
	links := regexp.MustCompile(`href="[^"]*"`)
	shape := regexp.MustCompile(`<(h2|h3|p|ul|ol|li|table|tr|td|pre|code)[ >]`)
	for _, want := range []string{"it", "en", "ro"} {
		cs, lang, err := Load(want)
		if err != nil || lang != want || len(cs) != len(base) {
			t.Fatalf("%s: %d chapters, language %s, error %v", want, len(cs), lang, err)
		}
		for i, c := range cs {
			body := string(c.Body)
			for _, m := range href.FindAllStringSubmatch(body, -1) {
				if l := m[1]; !ok[l] && !ok["/manual/"+c.Slug+l] {
					t.Errorf("%s/%s: broken link %s", want, c.Slug, l)
				}
			}
			if strings.Contains(body, "**") || strings.Contains(body, "](") {
				t.Errorf("%s/%s: Markdown not interpreted", want, c.Slug)
			}
			b := string(base[i].Body)
			if c.Slug != base[i].Slug {
				t.Errorf("%s: chapter %s instead of %s", want, c.Slug, base[i].Slug)
			}
			tags := func(s string) string {
				return strings.Join(shape.FindAllString(s, -1), "")
			}
			if tags(body) != tags(b) {
				t.Errorf("%s/%s: structure different from the English one", want, c.Slug)
			}
			if x, y := links.FindAllString(body, -1), links.FindAllString(b, -1); len(x) != len(y) {
				t.Errorf("%s/%s: %d links, in English %d", want, c.Slug, len(x), len(y))
			}
		}
	}
}
