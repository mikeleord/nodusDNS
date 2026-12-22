// Package manual: the manual shown in the panel. The chapters are Markdown
// files (<language>/NN-name.md) embedded in the binary: the manual works
// without Internet and always matches the installed version.
package manual

import (
	"embed"
	"fmt"
	"html"
	"html/template"
	"io/fs"
	"regexp"
	"strings"
)

//go:embed it/*.md en/*.md ro/*.md
var files embed.FS

// Base: the language whose headings give the anchors of every language.
const Base = "en"

// Default: the default language when the requested one is missing.
const Default = "en"

// Section: a «## » heading of the chapter.
type Section struct{ ID, Title string }

// Chapter: a chapter ready to show.
type Chapter struct {
	Slug, Title string
	Intro       template.HTML // first paragraph
	Body        template.HTML // everything, title excluded
	Sections    []Section
	ids         []string // anchors of all headings, in order
}

// The anchors of a chapter, in the order of the headings, are the English ones in
// every language: so the links from the panel and from the other chapters
// always work.

// Load reads the chapters of language lang, in order. If there is no
// translation it returns the English ones (the language used is the second value).
func Load(lang string) ([]Chapter, string, error) {
	names, _ := fs.Glob(files, lang+"/*.md")
	if len(names) == 0 {
		lang = Default
		names, _ = fs.Glob(files, lang+"/*.md")
	}
	var out []Chapter
	for _, n := range names {
		b, err := files.ReadFile(n)
		if err != nil {
			return nil, lang, err
		}
		_, slug, ok := strings.Cut(strings.TrimSuffix(n[strings.LastIndex(n, "/")+1:], ".md"), "-")
		if !ok {
			return nil, lang, fmt.Errorf("manual: invalid name: %s", n)
		}
		var ids []string
		if lang != Base {
			if ids, err = anchors(n[strings.LastIndex(n, "/")+1:]); err != nil {
				return nil, lang, err
			}
		}
		c, err := parse(string(b), ids)
		if err != nil {
			return nil, lang, fmt.Errorf("manual: %s: %w", n, err)
		}
		c.Slug = slug
		out = append(out, c)
	}
	return out, lang, nil
}

// anchors: the anchors of the English chapter with the same file name.
func anchors(name string) ([]string, error) {
	b, err := files.ReadFile(Base + "/" + name)
	if err != nil {
		return nil, err
	}
	c, err := parse(string(b), nil)
	return c.ids, err
}

var (
	reCode = regexp.MustCompile("`([^`]+)`")
	reBold = regexp.MustCompile(`\*\*(.+?)\*\*`)
	reLink = regexp.MustCompile(`\[([^\]]+)\]\(((?:/|https://|#)[^)\s]*)\)`)
	reNum  = regexp.MustCompile(`^\d+\. `)
)

// inline: bold, `code` and links; everything else is text.
func inline(s string) string {
	var codes []string
	s = reCode.ReplaceAllStringFunc(html.EscapeString(strings.ReplaceAll(s, "\x00", "")), func(m string) string {
		codes = append(codes, "<code>"+strings.Trim(m, "`")+"</code>")
		return fmt.Sprintf("\x00%d\x00", len(codes)-1)
	})
	s = reBold.ReplaceAllString(s, "<b>$1</b>")
	s = reLink.ReplaceAllString(s, `<a href="$2">$1</a>`)
	for i, c := range codes {
		s = strings.Replace(s, fmt.Sprintf("\x00%d\x00", i), c, 1)
	}
	return s
}

// anchor: "What's an ID" -> "what-s-an-id" (accented letters lose the accent).
func anchor(s string) string {
	s = strings.NewReplacer("à", "a", "è", "e", "é", "e", "ì", "i", "ò", "o", "ù", "u").Replace(strings.ToLower(s))
	return strings.Join(strings.FieldsFunc(s, func(r rune) bool { return (r < 'a' || r > 'z') && (r < '0' || r > '9') }), "-")
}

// parse understands the little Markdown that is needed: headings, paragraphs, lists,
// tables, ``` blocks and notes («> »). ids = heading anchors, used instead of
// the ones derived from the text (empty = from the text).
func parse(src string, ids []string) (Chapter, error) {
	var c Chapter
	var b strings.Builder
	lines := strings.Split(strings.ReplaceAll(src, "\r", ""), "\n")
	cells := func(l string) []string {
		p := strings.Split(strings.Trim(strings.TrimSpace(l), "|"), "|")
		for i := range p {
			p[i] = strings.TrimSpace(p[i])
		}
		return p
	}
	special := func(l string) bool {
		return l == "" || strings.HasPrefix(l, "#") || strings.HasPrefix(l, "- ") || strings.HasPrefix(l, "> ") ||
			strings.HasPrefix(l, "|") || strings.HasPrefix(l, "```") || reNum.MatchString(l)
	}
	// text joins to an item the lines that continue it
	text := func(i int, first string) (string, int) {
		for i+1 < len(lines) && !special(strings.TrimSpace(lines[i+1])) {
			i++
			first += " " + strings.TrimSpace(lines[i])
		}
		return first, i
	}
	list := func(i int, tag string, item func(string) (string, bool)) int {
		open := "<" + tag
		// a numbered list interrupted by a code block continues
		if n, _, _ := strings.Cut(strings.TrimSpace(lines[i]), "."); tag == "ol" && n != "1" {
			open += " start=\"" + n + "\""
		}
		b.WriteString(open + ">\n")
		for i < len(lines) {
			v, ok := item(strings.TrimSpace(lines[i]))
			if !ok {
				break
			}
			v, i = text(i, v)
			b.WriteString("<li>" + inline(v) + "</li>\n")
			i++
		}
		b.WriteString("</" + tag + ">\n")
		return i - 1
	}
	for i := 0; i < len(lines); i++ {
		l := strings.TrimSpace(lines[i])
		switch {
		case l == "":
		case strings.HasPrefix(l, "```"):
			var code []string
			for i++; i < len(lines) && !strings.HasPrefix(lines[i], "```"); i++ {
				code = append(code, lines[i])
			}
			if i >= len(lines) {
				return c, fmt.Errorf("``` block not closed")
			}
			t := html.EscapeString(strings.Join(code, "\n"))
			b.WriteString("<pre>" + t + "</pre>\n")
		case strings.HasPrefix(l, "# "):
			c.Title = l[2:]
		case strings.HasPrefix(l, "## "), strings.HasPrefix(l, "### "):
			mark, title, _ := strings.Cut(l, " ")
			s := Section{anchor(title), title}
			if n := len(c.ids); ids != nil {
				if n >= len(ids) {
					return c, fmt.Errorf("more headings than in English: %s", title)
				}
				s.ID = ids[n]
			}
			for _, id := range c.ids {
				if id == s.ID {
					return c, fmt.Errorf("repeated heading: %s", title)
				}
			}
			c.ids = append(c.ids, s.ID)
			if mark == "##" {
				c.Sections = append(c.Sections, s)
			}
			fmt.Fprintf(&b, "<h%d id=\"%s\">%s</h%d>\n", len(mark), s.ID, inline(title), len(mark))
		case strings.HasPrefix(l, "- "):
			i = list(i, "ul", func(s string) (string, bool) { return strings.CutPrefix(s, "- ") })
		case reNum.MatchString(l):
			i = list(i, "ol", func(s string) (string, bool) {
				m := reNum.FindString(s)
				return s[len(m):], m != ""
			})
		case strings.HasPrefix(l, "> "):
			var t string
			t, i = text(i, l[2:])
			b.WriteString("<p class=\"note\">" + inline(t) + "</p>\n")
		case strings.HasPrefix(l, "|"):
			head := cells(l)
			b.WriteString("<div class=\"scroll\"><table><thead><tr>")
			for _, h := range head {
				b.WriteString("<th>" + inline(h) + "</th>")
			}
			b.WriteString("</tr></thead><tbody>\n")
			for i++; i < len(lines) && strings.HasPrefix(strings.TrimSpace(lines[i]), "|"); i++ {
				row := cells(lines[i])
				if strings.Trim(strings.Join(row, ""), "-: ") == "" {
					continue
				}
				if len(row) != len(head) {
					return c, fmt.Errorf("table with different columns: %s", lines[i])
				}
				b.WriteString("<tr>")
				for _, v := range row {
					b.WriteString("<td>" + inline(v) + "</td>")
				}
				b.WriteString("</tr>\n")
			}
			i--
			b.WriteString("</tbody></table></div>\n")
		default:
			var t string
			t, i = text(i, l)
			if c.Intro == "" {
				c.Intro = template.HTML(inline(t))
			}
			b.WriteString("<p>" + inline(t) + "</p>\n")
		}
	}
	if ids != nil && len(c.ids) != len(ids) {
		return c, fmt.Errorf("%d headings, %d in English", len(c.ids), len(ids))
	}
	if c.Title == "" || c.Intro == "" {
		return c, fmt.Errorf("heading or introduction missing")
	}
	c.Body = template.HTML(b.String())
	return c, nil
}
