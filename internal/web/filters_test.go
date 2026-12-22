package web

import (
	"bytes"
	"encoding/json"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"nodusdns/internal/filter"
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
