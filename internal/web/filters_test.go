package web

import (
	"bytes"
	"encoding/json"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"testing"
	"time"

	"nodusdns/internal/filter"
	"nodusdns/internal/realip"
	"nodusdns/internal/store"
)

func (e *env) front(host, path, accept string) *httptest.ResponseRecorder {
	r := httptest.NewRequest("GET", "http://"+host+path, nil)
	r.Header.Set("Accept", accept)
	r.Header.Set("Accept-Language", "it")
	w := httptest.NewRecorder()
	e.app.Front(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(299) })).ServeHTTP(w, r)
	return w
}

func TestBlockPage(t *testing.T) {
	e := newEnv(t)
	e.app.Filter.PageAddr = "10.0.0.5"
	if w := e.front("ads.example", "/", "text/html"); w.Code != 299 {
		t.Errorf("block page off: %d", w.Code)
	}
	e.app.Store.AddCustom("ads.example", "block")
	e.app.Store.SetSetting("server_name", "dns.example.com")
	if ok, msg := e.post("/settings", url.Values{"mode": {"page"}}); !ok {
		t.Fatal(msg)
	}
	e.app.Filter.Rebuild(false)
	if ok, msg := e.post("/settings/page", url.Values{"title": {"Alt <b>"}, "text": {"Ask <i>dad</i>"}, "contact": {"dad@home.example"}, "reason": {"1"}, "hosts": {"panel.elsewhere.example"}}); !ok {
		t.Fatal(msg)
	}
	for _, h := range []string{"10.0.0.5", "dnsbox", "dns.example.com", "tel.dns.example.com", "panel.elsewhere.example", "[fd00::1]:80", "dnsbox.local"} {
		if w := e.front(h, "/", "text/html"); w.Code != 299 {
			t.Errorf("%s does not lead to the panel: %d", h, w.Code)
		}
	}
	w := e.front("www.ads.example", "/x", "text/html,*/*")
	b := w.Body.String()
	for _, want := range []string{"Alt &lt;b&gt;", "www.ads.example", "Ask &lt;i&gt;dad", "Bloccato da chi gestisce questa rete", "mailto:dad@home.example?subject=www.ads.example", "Bloccato da nodusDNS"} {
		if !strings.Contains(b, want) {
			t.Errorf("missing %q in %s", want, b)
		}
	}
	if w.Code != 403 || w.Header().Get("Cache-Control") != "no-store" {
		t.Errorf("%d %v", w.Code, w.Header())
	}
	if w := e.front("www.ads.example", "/a.js", "*/*"); w.Code != 403 || w.Body.Len() != 0 {
		t.Errorf("script: %d %d byte", w.Code, w.Body.Len())
	}
	if w := e.front("www.ads.example", "/.well-known/acme-challenge/abc", "*/*"); w.Code != 404 {
		t.Errorf("acme: %d", w.Code)
	}
	if code, b := e.get("/settings/page/preview"); code != 200 || !strings.Contains(b, "www.example.com") {
		t.Errorf("preview: %d", code)
	}
}

func TestPause(t *testing.T) {
	e := newEnv(t)
	if ok, msg := e.post("/pause", url.Values{"min": {"30"}}); !ok {
		t.Fatal(msg)
	}
	if _, b := e.get("/"); !strings.Contains(b, "riparte da solo tra 30 minuti") {
		t.Error("pause notice missing")
	}
	if ok, _ := e.post("/pause", url.Values{"min": {"999"}}); ok {
		t.Error("any duration accepted")
	}
	e.post("/pause", url.Values{"min": {"0"}})
	if _, b := e.get("/blocklist"); !strings.Contains(b, "Sospendi il blocco per") {
		t.Error("pause buttons missing")
	}
	id, err := e.app.Store.SaveProfile(store.Profile{Name: "Kids"})
	if err != nil {
		t.Fatal(err)
	}
	if ok, msg := e.post(profURL(id)+"/pause", url.Values{"min": {"5"}}); !ok {
		t.Fatal(msg)
	}
	if _, b := e.get(profURL(id)); !strings.Contains(b, "Profilo in pausa") {
		t.Error("profile pause not visible")
	}
}

func (e *env) importFilters(t *testing.T, b []byte, replace string) (bool, string) {
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	fw, _ := mw.CreateFormFile("file", "f.json")
	fw.Write(b)
	mw.WriteField("replace", replace)
	mw.Close()
	r := httptest.NewRequest("POST", "/settings/backup/filters", &buf)
	r.Header.Set("Content-Type", mw.FormDataContentType())
	r.Header.Set("X-Fetch", "1")
	r.AddCookie(&http.Cookie{Name: cookieName, Value: e.cookie})
	w := httptest.NewRecorder()
	e.h.ServeHTTP(w, r)
	var j struct {
		OK  bool
		Msg string
	}
	if err := json.Unmarshal(w.Body.Bytes(), &j); err != nil {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	return j.OK, j.Msg
}

func TestFiltersFile(t *testing.T) {
	e := newEnv(t)
	st := e.app.Store
	if ok, msg := e.post("/blocklist/add", url.Values{"url": {"http://127.0.0.1:1/regex.txt"}, "format": {"regex"}}); !ok {
		t.Fatal(msg)
	}
	if ok, _ := e.post("/blocklist/add", url.Values{"url": {"http://127.0.0.1:1/b.txt"}, "format": {"nosuch"}}); ok {
		t.Error("unknown format accepted")
	}
	st.AddCustom("my.example", "block")
	e.post("/blocklist/rules", url.Values{"rules": {"||one.example^"}})
	e.post("/blocklist/interval", url.Values{"hours": {"72"}})
	st.SetServices([]string{"youtube"})
	_, file := e.get("/settings/backup/filters")

	// another server: everything is replaced
	o := newEnv(t)
	o.app.Store.AddCustom("old.example", "block")
	if ok, msg := o.importFilters(t, []byte(file), "1"); !ok {
		t.Fatal(msg)
	}
	src, _ := o.app.Store.Sources()
	last := src[len(src)-1]
	if last.URL != "http://127.0.0.1:1/regex.txt" || last.Format != filter.FormatRegex || !last.Enabled {
		t.Errorf("list: %+v", last)
	}
	block, _ := o.app.Store.Custom("block")
	svc, _ := o.app.Store.EnabledServices()
	if strings.Join(block, " ") != "my.example" || o.app.Filter.Rules() != "||one.example^" || o.app.Filter.IntervalHours() != 72 || !svc["youtube"] {
		t.Errorf("%v %q %d %v", block, o.app.Filter.Rules(), o.app.Filter.IntervalHours(), svc)
	}
	// added without removing or repeating
	o.post("/blocklist/rules", url.Values{"rules": {"||two.example^\n||one.example^"}})
	if ok, msg := o.importFilters(t, []byte(file), ""); !ok {
		t.Fatal(msg)
	}
	if o.app.Filter.Rules() != "||two.example^\n||one.example^" {
		t.Errorf("rules: %q", o.app.Filter.Rules())
	}
	if ok, _ := o.importFilters(t, []byte(`{"app":"x"}`), ""); ok {
		t.Error("any file accepted")
	}
	if len(o.app.Backup.List()) == 0 {
		t.Error("no copy before the import")
	}
}

// From port 80 to HTTPS: only towards names of ours, never the one received.
func TestRedirectHost(t *testing.T) {
	e := newEnv(t)
	to := func(host string) string {
		r := httptest.NewRequest("GET", "/", nil)
		r.Host = host
		return e.app.redirectHost(r)
	}
	home := map[string]string{"10.0.0.5": "10.0.0.5", "10.0.0.5:80": "10.0.0.5", "[fd00::1]:80": "fd00::1", "[fe80::1%@x]": "fe80::1", "dnsbox": "dnsbox",
		"dnsbox.local": "dnsbox.local", "DNSbox.lan": "dnsbox.lan", "dns.home.arpa": "dns.home.arpa"}
	for h, want := range home {
		if got := to(h); got != want {
			t.Errorf("%s goes to %q, want %q", h, got, want)
		}
	}
	for _, h := range []string{"other.example", "lan.other.example", "a b", "", "x/y", "evil.example/@dnsbox"} {
		if got := to(h); got != "" {
			t.Errorf("without a server name %q goes to %q", h, got)
		}
	}
	w := httptest.NewRecorder()
	r := httptest.NewRequest("GET", "http://other.example/", nil)
	r.Header.Set("Accept-Language", "it")
	e.app.NoRedirect(w, r)
	if w.Code != 421 || w.Header().Get("Location") != "" || strings.Contains(w.Body.String(), "other.example") || !strings.Contains(w.Body.String(), "Riapri") {
		t.Errorf("no name: %d %s", w.Code, w.Body)
	}

	e.app.Store.SetSetting("server_name", "dns.home.example")
	e.app.Store.SetSetting("page_hosts", "panel.elsewhere.example")
	e.app.front.at = time.Time{}
	home["other.example"], home["dns.home.example.other.example"], home["a b"] = "dns.home.example", "dns.home.example", "dns.home.example"
	home["tel.dns.home.example"], home["panel.elsewhere.example"] = "tel.dns.home.example", "panel.elsewhere.example"
	for h, want := range home {
		if got := to(h); got != want {
			t.Errorf("with a server name %s goes to %q, want %q", h, got, want)
		}
	}
	// address: our port, or the one of the reverse proxy
	for _, c := range []struct{ proxy, host, want string }{
		{"", "dns.home.example:80", "https://dns.home.example:8443/"},
		{"", "[fd00::1]", "https://[fd00::1]:8443/"},
		{"192.0.2.1/32", "dns.home.example", "https://dns.home.example/"},
		{"192.0.2.1/32", "dns.home.example:8444", "https://dns.home.example:8444/"},
		{"192.0.2.1/32", "other.example", "https://dns.home.example/"},
	} {
		r := httptest.NewRequest("GET", "/", nil) // from 192.0.2.1
		r.Host = c.host
		got := ""
		realip.Handler(func() []netip.Prefix { return realip.ParseNets(c.proxy) }, http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
			got = e.app.RedirectURL(r, "8443")
		})).ServeHTTP(httptest.NewRecorder(), r)
		if got != c.want {
			t.Errorf("%+v: %q", c, got)
		}
	}
}
