package web

import (
	"encoding/json"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"nodusdns/internal/listen"
	"nodusdns/internal/manual"
	"nodusdns/internal/querylog"
	"nodusdns/internal/store"
)

// The "?" buttons lead to a heading that exists, in every language.
func TestHelpAnchors(t *testing.T) {
	ids := map[string]bool{}
	chapters, _, err := manual.Load(manual.Base)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range chapters {
		ids[c.Slug] = true
		for _, m := range regexp.MustCompile(` id="([^"]+)"`).FindAllStringSubmatch(string(c.Body), -1) {
			ids[c.Slug+"#"+m[1]] = true
		}
	}
	files, _ := os.ReadDir("templates")
	n := 0
	for _, f := range files {
		b, _ := os.ReadFile("templates/" + f.Name())
		for _, m := range regexp.MustCompile(`help "([^"]+)"`).FindAllStringSubmatch(string(b), -1) {
			if n++; !ids[m[1]] {
				t.Errorf("%s: the manual does not have %s", f.Name(), m[1])
			}
		}
	}
	if n < 20 {
		t.Errorf("only %d ? buttons", n)
	}
}

func TestProfilePermit(t *testing.T) {
	e := newEnv(t)
	id, err := e.app.Store.SaveProfile(store.Profile{Name: "Teens"})
	if err != nil {
		t.Fatal(err)
	}
	path := profURL(id)
	if ok, msg := e.post(path, url.Values{"name": {"Teens"}, "network": {"1"}, "services": {"1"},
		"svc:tiktok": {"allowed"}, "svc:reddit": {"always"}, "svc:steam": {"scheduled"}, "svc:discord": {""}, "svc:x": {"nosuch"}}); !ok {
		t.Fatal(msg)
	}
	p, _ := e.app.Store.Profile(id)
	if !slices.Equal(p.Rules.Permit, []string{"tiktok"}) || !slices.Equal(p.Rules.Services, []string{"reddit"}) || !slices.Equal(p.Rules.Timed, []string{"steam"}) {
		t.Errorf("rules: %+v", p.Rules)
	}
}

func TestFirefoxPolicy(t *testing.T) {
	e := newEnv(t)
	e.app.Store.AddZone("home.lan", 300)
	e.app.Store.AddZone("iot.home.lan", 300)
	e.app.Store.AddZone("1.168.192.in-addr.arpa", 300)
	id, _ := e.app.Store.SaveDevice(store.Device{Name: "Pc", Ident: "pc-aaaaaaaa", Label: store.LabelHome, Enabled: true})
	load := func(q string) firefoxDoH {
		t.Helper()
		code, body := e.get(firefoxPath + q)
		var f struct {
			Policies struct{ DNSOverHTTPS firefoxDoH } `json:"policies"`
		}
		if err := json.Unmarshal([]byte(body), &f); code != 200 || err != nil {
			t.Fatalf("%s: %d %v %s", q, code, err, body)
		}
		return f.Policies.DNSOverHTTPS
	}
	p := load("")
	if !p.Enabled || !p.Locked || p.Fallback || !strings.HasSuffix(p.ProviderURL, "/dns-query") || !slices.Equal(p.ExcludedDomains, []string{"home.lan"}) {
		t.Errorf("default: %+v", p)
	}
	p = load("?device=" + strconv.FormatInt(id, 10) + "&fallback=1&unlocked=1")
	if p.Locked || !p.Fallback || !strings.HasSuffix(p.ProviderURL, "/dns-query/pc-aaaaaaaa") {
		t.Errorf("with the choices: %+v", p)
	}
	if code, _ := e.get(firefoxPath + "?device=999"); code != 404 {
		t.Errorf("non-existent device: %d", code)
	}
	e.app.Listen.Now.Off = []string{listen.DoH}
	if code, _ := e.get(firefoxPath); code != 409 {
		t.Errorf("DoH off: %d", code)
	}
}

func TestQueryLogPage(t *testing.T) {
	e := newEnv(t)
	const page = "/resolution/query-log"
	ql := e.app.QueryLog
	ql.Add([]byte{192, 168, 1, 7}, 0, "first.example.", 1, "DNS", false)
	if _, body := e.get(page); strings.Contains(body, "first.example") {
		t.Error("when off it must not log")
	}
	if ok, _ := e.post(page+"/start", url.Values{"min": {"600"}}); ok || ql.State().On {
		t.Error("unexpected duration accepted")
	}
	if ok, msg := e.post(page+"/start", url.Values{"min": {"5"}}); !ok {
		t.Fatal(msg)
	}
	ql.Add([]byte{192, 168, 1, 7}, 0, "good.example.", 1, "DNS", false)
	ql.Add([]byte{192, 168, 1, 8}, 0, "bad.example.", 28, "DoH", true)
	_, body := e.get(page)
	for _, w := range []string{"good.example", "bad.example", "192.168.1.8", "AAAA", "DoH"} {
		if !strings.Contains(body, w) {
			t.Errorf("missing %q", w)
		}
	}
	if _, body = e.get(page + "?blocked=1"); strings.Contains(body, "good.example") || !strings.Contains(body, "bad.example") {
		t.Error("blocked-only filter")
	}
	if _, body = e.get(page + "?q=1.7"); !strings.Contains(body, "good.example") || strings.Contains(body, "bad.example") {
		t.Error("filter by address")
	}
	// read-only users see the warning, not the rows
	ve := &env{t: t, h: e.h, app: e.app, cookie: e.addUser("granny", store.RoleViewer)}
	if _, body = ve.get("/"); !strings.Contains(body, "Registro temporaneo delle richieste acceso") {
		t.Error("notice missing")
	}
	if ok, _ := ve.post(page+"/start", url.Values{"min": {"5"}}); ok {
		t.Error("read-only turned the log on")
	}
	if _, body = e.get("/api/stats"); strings.Contains(body, "192.168.1.8") {
		t.Error("rows in the API")
	}
	e.post(page+"/stop", url.Values{"keep": {"1"}})
	if _, body = e.get(page); ql.State().On || !strings.Contains(body, "bad.example") {
		t.Error("turn off and keep")
	}
	e.post(page+"/stop", url.Values{"keep": {"0"}})
	if _, body = e.get(page); strings.Contains(body, "bad.example") {
		t.Error("turn off and delete")
	}
	if querylog.Keep != time.Hour {
		t.Error("the manual says one hour")
	}
}
