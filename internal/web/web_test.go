package web

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"mime/multipart"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"nodusdns/internal/listen"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"nodusdns/internal/auth"
	"nodusdns/internal/backup"
	"nodusdns/internal/certs"
	"nodusdns/internal/crowdsec"
	"nodusdns/internal/devices"
	"nodusdns/internal/dnscrypt"
	"nodusdns/internal/dohproxy"
	"nodusdns/internal/edition"
	"nodusdns/internal/filter"
	"nodusdns/internal/forwarder"
	"nodusdns/internal/health"
	"nodusdns/internal/notify"
	"nodusdns/internal/outbound"
	"nodusdns/internal/plugins"
	"nodusdns/internal/report"
	"nodusdns/internal/resolver"
	"nodusdns/internal/secret"
	"nodusdns/internal/stats"
	"nodusdns/internal/store"
	"nodusdns/internal/tlsui"

	_ "nodusdns/internal/modules/christmas" // official module for TestOfficialModule
)

type env struct {
	t      *testing.T
	app    *App
	h      http.Handler
	dir    string
	cookie string // administrator session
}

func newEnv(t *testing.T) *env {
	t.Helper()
	dir := t.TempDir()
	db, err := store.Open(filepath.Join(dir, "nodusdns.db"), filter.Catalog)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	// as in production: encrypted credentials (CrowdSec, two-step verification)
	box, err := secret.Load(filepath.Join(dir, "keys", "db.key"))
	if err != nil {
		t.Fatal(err)
	}
	db.UseSecrets(box)
	fm, err := filter.New(db, dir, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	db.SeedUpstreams(resolver.Presets)
	res, err := resolver.New(db, dir, "127.0.0.1:1")
	if err != nil {
		t.Fatal(err)
	}
	// no network in tests: anything is fine except the "broken" server
	res.Probe = func(_ context.Context, s forwarder.Server) error {
		if strings.HasPrefix(s.Host, "broken.") {
			return errors.New("certificate of another server")
		}
		return nil
	}
	res.TLSCheck = func() bool { return true }
	cm, err := certs.New(db, dir, filepath.Join(dir, "etc-tls", "fullchain.pem"), "")
	if err != nil {
		t.Fatal(err)
	}
	out, _ := outbound.Open(dir)
	nt := notify.New(filepath.Join(dir, "notify.json"))
	st := stats.New(1000)
	st.AddQuery("example.com.", 1, false)
	st.AddQuery("ads.example.", 1, true)
	db.AddDaily(time.Now().Format("2006-01-02"), 2, 1)
	hm := health.New(db, nt)
	hm.Add("x", "Test", func(context.Context) (bool, bool, string) { return false, true, "to look at" })
	hm.RunOnce(t.Context())
	app := &App{Stats: st, Store: db, Filter: fm, TopN: 10, Resolver: res,
		RecursorConf: filepath.Join(dir, "recursor.yml"), TLSCert: filepath.Join(dir, "etc-tls", "fullchain.pem"),
		DNSCrypt: dnscrypt.New(dir), Outbound: out, CrowdSec: crowdsec.New(db, ""),
		Listen:  Listen{Now: listen.Conf{DNS: 53, DoT: 853, DoQ: 8853, HTTP: 80, HTTPS: 443, Off: []string{listen.DNSCrypt}}, Dir: dir},
		DNSAddr: "127.0.0.1", FilterAddr: "127.0.0.1:1", RecursorAddr: "127.0.0.1:1",
		Certs: cm, Backup: &backup.Manager{Store: db, DataDir: dir}, Health: hm, Notify: nt,
		Devices: devices.New(db, dir, fm.Services, nil)}
	app.Report = report.New(db, nt, hm, nil)
	e := &env{t: t, app: app, h: italianTests(app.Handler()), dir: dir}
	e.cookie = e.addUser("admin", store.RoleAdmin)
	return e
}

// addUser creates a user and returns the cookie of their session.
func (e *env) addUser(name, role string) string {
	e.t.Helper()
	hash, _ := auth.Hash("horse-battery-9")
	id, err := e.app.Store.AddUser(store.User{Username: name, Pass: hash, Role: role})
	if err != nil {
		e.t.Fatal(err)
	}
	tok, th, _ := auth.NewToken()
	e.app.Store.AddSession(th, id)
	return tok
}

func (e *env) req(method, path string, body io.Reader) *http.Request {
	r := httptest.NewRequest(method, path, body)
	if e.cookie != "" {
		r.AddCookie(&http.Cookie{Name: cookieName, Value: e.cookie})
	}
	if method == "POST" {
		r.Header.Set("Origin", "http://example.com")
	}
	return r
}

func (e *env) get(path string) (int, string) {
	e.t.Helper()
	rec := httptest.NewRecorder()
	e.h.ServeHTTP(rec, e.req("GET", path, nil))
	return rec.Code, rec.Body.String()
}

// post like the page (fetch): answers with JSON {ok, msg}.
func (e *env) post(path string, form url.Values) (bool, string) {
	e.t.Helper()
	req := e.req("POST", path, strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("X-Fetch", "1")
	return e.do(req)
}

func (e *env) do(req *http.Request) (bool, string) {
	e.t.Helper()
	rec := httptest.NewRecorder()
	e.h.ServeHTTP(rec, req)
	var j struct {
		OK  bool
		Msg string
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &j); err != nil {
		e.t.Fatalf("%s: non-JSON answer (%d): %.200s", req.URL.Path, rec.Code, rec.Body.String())
	}
	return j.OK, j.Msg
}

// Every page opens without template errors (the page gets to the end).
func TestPagesRender(t *testing.T) {
	e := newEnv(t)
	e.app.Store.AddZone("home.lan", 300)
	for _, p := range []string{"/", "/blocklist", "/blocklist/rules", "/manual", "/manual/getting-started", "/manual/api", "/services", "/resolution", "/resolution/local-zones",
		"/resolution/local-zones/home.lan", "/resolution/query", "/resolution/query-log", "/devices", "/devices/profiles", "/settings/watched", "/settings", "/settings/security", "/settings/protocols", "/settings/devices",
		"/settings/certificates", "/settings/alerts", "/settings/backup", "/settings/users", "/settings/plugins", "/account"} {
		code, body := e.get(p)
		if code != 200 || !strings.Contains(body, "</html>") {
			t.Errorf("%s: %d, incomplete page (%d bytes)", p, code, len(body))
		}
	}
	if code, _ := e.get("/resolution/local-zones/none.lan"); code == 200 {
		t.Error("non-existent zone: want an answer other than 200")
	}
	_, body := e.get("/")
	for _, want := range []string{"Ultimi 30 giorni", "Stato del servizio", "to look at", "ads.example"} {
		if !strings.Contains(body, want) {
			t.Errorf("dashboard without %q", want)
		}
	}
	code, body := e.get("/api/stats")
	if code != 200 || !strings.Contains(body, `"all":2`) {
		t.Errorf("api: %d %s", code, body)
	}
}

func TestCustomAndZoneRecords(t *testing.T) {
	e := newEnv(t)
	if ok, msg := e.post("/custom/add", url.Values{"kind": {"block"}, "domains": {"tracker.example\nnot valid!"}}); !ok {
		t.Errorf("exception: %s", msg)
	}
	if bl, _ := e.app.Store.Custom("block"); len(bl) != 1 || bl[0] != "tracker.example" {
		t.Errorf("blocks: %v", bl)
	}
	if ok, msg := e.post("/resolution/local-zones/add", url.Values{"zone": {"home.lan"}}); !ok {
		t.Fatalf("zone: %s", msg)
	}
	ok, msg := e.post("/resolution/local-zones/home.lan/save", url.Values{"host": {"nas"}, "type": {"A"}, "value": {"10.0.0.2"}})
	if !ok {
		t.Fatalf("record: %s", msg)
	}
	if ok, _ := e.post("/resolution/local-zones/home.lan/save", url.Values{"host": {"@"}, "type": {"CNAME"}, "value": {"other.example"}}); ok {
		t.Error("CNAME at the apex accepted")
	}
	if ok, _ := e.post("/resolution/local-zones/home.lan/save", url.Values{"host": {"x"}, "type": {"A"}, "value": {"300.1.1.1"}}); ok {
		t.Error("invalid IPv4 accepted")
	}
	recs, _ := e.app.Store.ZoneRecords("home.lan")
	if len(recs) != 1 || recs[0].Value != "10.0.0.2" {
		t.Errorf("saved records: %+v", recs)
	}
	_, body := e.get("/resolution/local-zones/home.lan")
	if !strings.Contains(body, "10.0.0.2") {
		t.Error("the record does not appear on the zone page")
	}
}

func TestCertsAndAlertsForms(t *testing.T) {
	e := newEnv(t)
	// without token: saved, but it warns that it is missing
	if _, msg := e.post("/settings/certificates", url.Values{"domain": {"dns.example.com"}, "provider": {"cloudflare"}, "wildcard": {"1"}}); !strings.Contains(msg, "manca") {
		t.Errorf("without token: %s", msg)
	}
	if ok, msg := e.post("/settings/certificates", url.Values{"domain": {"dns.example.com"}, "provider": {"cloudflare"}, "cloudflare_token": {"cf-tok-9f2"}}); !ok {
		t.Errorf("with token: %s", msg)
	}
	_, body := e.get("/settings/certificates")
	if strings.Contains(body, "cf-tok-9f2") {
		t.Error("the token appears in the page")
	}
	if !strings.Contains(body, `value="dns.example.com"`) {
		t.Error("server name not saved")
	}
	if ok, _ := e.post("/settings/alerts", url.Values{"telegram_on": {"1"}}); ok {
		t.Error("Telegram without token accepted")
	}
	if ok, msg := e.post("/settings/alerts", url.Values{"webhook_on": {"1"}, "webhook_url": {"https://example.com/hook"}, "webhook_token": {"tok-secret"}}); !ok {
		t.Errorf("webhook: %s", msg)
	}
	// language of the alerts: English at first; a form without the field keeps the chosen one
	if e.app.Notify.Lang() != "en" {
		t.Error("default language")
	}
	hook := url.Values{"webhook_on": {"1"}, "webhook_url": {"https://example.com/hook"}, "lang": {"ro"}}
	if ok, msg := e.post("/settings/alerts", hook); !ok || e.app.Notify.Lang() != "ro" {
		t.Errorf("language: %s", msg)
	}
	hook.Del("lang")
	if e.post("/settings/alerts", hook); e.app.Notify.Lang() != "ro" {
		t.Error("language lost")
	}
	hook.Set("lang", "xx")
	if ok, _ := e.post("/settings/alerts", hook); ok {
		t.Error("unknown language accepted")
	}
	if _, body := e.get("/settings/alerts"); strings.Contains(body, "tok-secret") {
		t.Error("the webhook token appears in the page")
	}
	em := url.Values{"email_on": {"1"}, "email_host": {"smtp.example.com"}, "email_security": {"tls"},
		"email_user": {"home"}, "email_password": {"pw-secret"}, "email_from": {"dns@example.com"},
		"email_to": {"a@example.com; b@example.com"}}
	if ok, msg := e.post("/settings/alerts", em); !ok {
		t.Errorf("email: %s", msg)
	}
	if c := e.app.Notify.Conf().Email; c.Port != 465 || len(c.To) != 2 || c.Password != "pw-secret" {
		t.Errorf("email saved wrongly: %+v", c)
	}
	_, body = e.get("/settings/alerts")
	if strings.Contains(body, "pw-secret") || !strings.Contains(body, `value="a@example.com, b@example.com"`) {
		t.Error("email password visible or recipients missing")
	}
	em.Set("email_to", "broken")
	if ok, _ := e.post("/settings/alerts", em); ok {
		t.Error("invalid recipient accepted")
	}
}

func TestBackupDownloadAndRestore(t *testing.T) {
	e := newEnv(t)
	e.app.Store.SetSetting("server_name", "dns.home.example")
	restarted := make(chan struct{}, 1)
	e.app.Restart = func() { restarted <- struct{}{} }
	rec := httptest.NewRecorder()
	e.h.ServeHTTP(rec, e.req("GET", "/settings/backup/download", nil))
	if rec.Code != 200 || !strings.Contains(rec.Header().Get("Content-Disposition"), ".tar.gz") {
		t.Fatalf("download: %d %v", rec.Code, rec.Header())
	}
	archive := rec.Body.Bytes()

	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	fw, _ := mw.CreateFormFile("file", "b.tar.gz")
	io.Copy(fw, bytes.NewReader(archive))
	mw.Close()
	req := e.req("POST", "/settings/backup/restore", &buf)
	req.Header.Set("Content-Type", mw.FormDataContentType())
	req.Header.Set("X-Fetch", "1")
	if ok, msg := e.do(req); !ok {
		t.Fatalf("restore: %s", msg)
	}
	select {
	case <-restarted:
	case <-time.After(3 * time.Second):
		t.Fatal("the app was not restarted")
	}
	if fs := e.app.Backup.List(); len(fs) != 1 {
		t.Errorf("copy before the restore: %+v", fs)
	}
	// a copy from the list can be downloaded; a made-up name cannot
	name := e.app.Backup.List()[0].Name
	if code, _ := e.get("/settings/backup/copies/" + name); code != 200 {
		t.Errorf("copy: %d", code)
	}
	if code, _ := e.get("/settings/backup/copies/..%2Fnodusdns.db"); code == 200 {
		t.Error("downloaded a file outside the list")
	}
}

// A backup file over the limit is refused without reading it all.
func TestBackupRestoreTooLarge(t *testing.T) {
	e := newEnv(t)
	old := maxBackupFile
	maxBackupFile = 64 << 10
	t.Cleanup(func() { maxBackupFile = old })
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	fw, _ := mw.CreateFormFile("file", "b.tar.gz")
	fw.Write(make([]byte, 4<<20))
	mw.Close()
	size := buf.Len()
	req := e.req("POST", "/settings/backup/restore", &buf)
	req.Header.Set("Content-Type", mw.FormDataContentType())
	req.Header.Set("X-Fetch", "1")
	if ok, msg := e.do(req); ok || !strings.Contains(msg, "al massimo 300 MB") {
		t.Errorf("answer: %v %q", ok, msg)
	}
	if read := size - buf.Len(); read > 128<<10 {
		t.Errorf("read %d bytes of %d, the limit is %d", read, size, maxBackupFile)
	}
}

// With test_instance: true the TEST INSTANCE stripe shows on every
// page, the login one too; without the flag it is not there.
func TestTestInstance(t *testing.T) {
	e := newEnv(t)
	if _, body := e.get("/"); strings.Contains(body, `class="test-instance"`) {
		t.Fatal("strip without test_instance")
	}
	e.app.TestInstance = true
	for _, p := range []string{"/", "/settings", "/blocklist"} {
		code, body := e.get(p)
		if code != 200 || !strings.Contains(body, `<div class="test-instance" role="note">ISTANZA DI PROVA</div>`) ||
			!strings.Contains(body, "<title>[ISTANZA DI PROVA] "+edition.Product) {
			t.Errorf("%s: label missing (%d)", p, code)
		}
	}
	e.cookie = ""
	if _, body := e.get("/login"); !strings.Contains(body, "ISTANZA DI PROVA") {
		t.Error("label missing on the sign-in page")
	}
}

// Settings › Plugins: page, wrong upload, unknown plugin.
func TestPluginPage(t *testing.T) {
	e := newEnv(t)
	pm, err := plugins.Open(filepath.Join(e.dir, "plugins"), e.dir, plugins.Host{})
	if err != nil {
		t.Fatal(err)
	}
	defer pm.Close()
	e.app.Plugins = pm
	if code, body := e.get("/settings/plugins"); code != 200 || !strings.Contains(body, "Nessun plugin installato") {
		t.Fatalf("plugin page: %d", code)
	}
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	fw, _ := mw.CreateFormFile("file", "x.zip")
	fw.Write([]byte("not a zip"))
	mw.Close()
	req := e.req("POST", "/settings/plugins/upload", &buf)
	req.Header.Set("Content-Type", mw.FormDataContentType())
	req.Header.Set("X-Fetch", "1")
	if ok, msg := e.do(req); ok || !strings.Contains(msg, "zip") {
		t.Errorf("broken zip accepted: %v %q", ok, msg)
	}
	if ok, _ := e.post("/settings/plugins/nobody/enable", url.Values{}); ok {
		t.Error("turned on a plugin that does not exist")
	}
	for _, f := range []string{"plugin_block.cdb", "plugin_allow.cdb"} {
		if _, err := os.Stat(filepath.Join(e.dir, f)); err != nil {
			t.Errorf("missing %s for dnsdist", f)
		}
	}
}

// Banner permission: the message of the christmas plugin shows on the login
// page (without login) and on the dashboard, as text (HTML protected), and
// disappears when the plugin is turned off.
func TestPluginBanner(t *testing.T) {
	if testing.Short() {
		t.Skip("builds a plugin")
	}
	e := newEnv(t)
	dir := t.TempDir()
	cmd := exec.Command(filepath.Join(runtime.GOROOT(), "bin", "go"), "build", "-buildmode=c-shared", "-o", filepath.Join(dir, "plugin.wasm"), ".")
	cmd.Dir = "../../plugins/example-banner"
	cmd.Env = append(os.Environ(), "GOOS=wasip1", "GOARCH=wasm")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("plugin build: %v\n%s", err, out)
	}
	wasm, _ := os.ReadFile(filepath.Join(dir, "plugin.wasm"))
	manifest, _ := os.ReadFile("../../plugins/example-banner/plugin.json")
	var buf bytes.Buffer
	z := zip.NewWriter(&buf)
	for name, b := range map[string][]byte{"plugin.json": manifest, "plugin.wasm": wasm} {
		w, _ := z.Create(name)
		w.Write(b)
	}
	z.Close()
	pm, err := plugins.Open(filepath.Join(e.dir, "plugins"), e.dir, plugins.Host{})
	if err != nil {
		t.Fatal(err)
	}
	defer pm.Close()
	e.app.Plugins = pm
	if _, err := pm.Install(buf.Bytes()); err != nil {
		t.Fatal(err)
	}
	pm.SetConfig("example-banner", `{"message":"Merry Christmas <script>x</script>","from":"01-01","to":"12-31"}`)
	// as in the browser: the request context ends with the response,
	// the plugin round starting in the background must not depend on it
	ctx, cancel := context.WithCancel(context.Background())
	req := e.req("POST", "/settings/plugins/example-banner/enable", strings.NewReader(url.Values{"permission": {"banner"}}.Encode())).WithContext(ctx)
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("X-Fetch", "1")
	ok, msg := e.do(req)
	cancel()
	if !ok {
		t.Fatalf("turn on: %s", msg)
	}
	// the installed plugin is off and does not keep the compiled module (A3): the
	// round after turning on compiles, with -race even more than 20 seconds
	for i := 0; i < 1200 && len(pm.Banners()) == 0; i++ {
		time.Sleep(50 * time.Millisecond)
	}
	if p, _ := pm.Get("example-banner"); p.LastErr != "" || len(pm.Banners()) != 1 {
		t.Fatalf("round after turning on: error %q, messages %v", p.LastErr, pm.Banners())
	}
	login := func() string {
		rec := httptest.NewRecorder()
		e.h.ServeHTTP(rec, httptest.NewRequest("GET", "/login", nil))
		return rec.Body.String()
	}
	want := "Merry Christmas &lt;script&gt;x&lt;/script&gt;"
	if body := login(); !strings.Contains(body, want) || strings.Contains(body, "<script>x") {
		t.Fatalf("sign-in page without the message (or with live HTML)")
	}
	if _, body := e.get("/"); !strings.Contains(body, want) {
		t.Fatal("dashboard without the message")
	}
	if _, body := e.get("/settings/plugins"); !strings.Contains(body, want) {
		t.Fatal("plugin page without the message")
	}
	if ok, msg := e.post("/settings/plugins/example-banner/disable", url.Values{}); !ok {
		t.Fatalf("turn off: %s", msg)
	}
	if body := login(); strings.Contains(body, "Merry Christmas") {
		t.Fatal("message left after turning off")
	}
	// on/off start a plugin round in the background: wait for it
	// before the test deletes the folder
	time.Sleep(500 * time.Millisecond)
}

// Official christmas module in the panel: «Official» mark, it turns on without
// permissions to tick, the banner shows on the login page and disappears
// when turned off; it cannot be removed.
func TestOfficialModule(t *testing.T) {
	e := newEnv(t)
	pm, err := plugins.Open(filepath.Join(e.dir, "plugins"), e.dir, plugins.Host{})
	if err != nil {
		t.Fatal(err)
	}
	defer pm.Close()
	e.app.Plugins = pm
	code, body := e.get("/settings/plugins")
	if code != 200 || !strings.Contains(body, "Auguri di Natale") || !strings.Contains(body, "Ufficiale") ||
		!strings.Contains(body, "Nessun plugin installato") {
		t.Fatalf("plugin page: %d", code)
	}
	if strings.Contains(body, "/settings/plugins/christmas/remove") {
		t.Error("the official module can be removed")
	}
	pm.SetConfig("christmas", `{"message":"Greetings <b>everyone</b>","from":"01-01","to":"12-31"}`)
	if ok, msg := e.post("/settings/plugins/christmas/enable", url.Values{}); !ok {
		t.Fatalf("turn on: %s", msg)
	}
	for i := 0; i < 200 && len(pm.Banners()) == 0; i++ {
		time.Sleep(25 * time.Millisecond)
	}
	login := func() string {
		rec := httptest.NewRecorder()
		e.h.ServeHTTP(rec, httptest.NewRequest("GET", "/login", nil))
		return rec.Body.String()
	}
	if body := login(); !strings.Contains(body, "Greetings &lt;b&gt;everyone&lt;/b&gt;") {
		t.Fatal("sign-in page without the message")
	}
	if ok, msg := e.post("/settings/plugins/christmas/disable", url.Values{}); !ok {
		t.Fatalf("turn off: %s", msg)
	}
	if body := login(); strings.Contains(body, "Greetings") {
		t.Fatal("message left after turning off")
	}
	if ok, _ := e.post("/settings/plugins/christmas/remove", url.Values{}); ok {
		t.Error("the official module was removed")
	}
	time.Sleep(500 * time.Millisecond) // background round
}

func TestCacheAdvancedACL(t *testing.T) {
	e := newEnv(t)
	if ok, msg := e.post("/resolution/cache", url.Values{}); !ok {
		t.Fatalf("flush all: %s", msg)
	}
	if b, _ := os.ReadFile(filepath.Join(e.dir, "recursor", "reload")); string(b) != ".\n" {
		t.Errorf("reload = %q", b)
	}
	if ok, _ := e.post("/resolution/cache", url.Values{"domain": {"Example.COM."}}); !ok {
		t.Error("flush domain")
	}
	if b, _ := os.ReadFile(filepath.Join(e.dir, "recursor", "reload")); string(b) != "example.com\n" {
		t.Errorf("reload = %q", b)
	}
	if ok, _ := e.post("/resolution/cache", url.Values{"domain": {"not valid!"}}); ok {
		t.Error("invalid domain accepted")
	}
	adv := url.Values{"qname_min": {"1"}, "timeout": {"900"}, "max_total": {"7000"}, "max_qperq": {"50"}, "max_depth": {"16"}}
	if ok, msg := e.post("/resolution/advanced", adv); !ok {
		t.Fatalf("advanced: %s", msg)
	}
	if e.app.Resolver.Advanced().Timeout != 900 {
		t.Error("timeout not saved")
	}
	adv.Set("max_depth", "999")
	if ok, _ := e.post("/resolution/advanced", adv); ok || e.app.Resolver.Advanced().MaxDepth != 16 {
		t.Error("depth out of range accepted")
	}
	if ok, _ := e.post("/resolution/advanced", url.Values{"reset": {"1"}}); !ok || e.app.Resolver.Advanced() != resolver.AdvancedDefault {
		t.Error("back to the defaults")
	}
	if ok, _ := e.post("/settings/acl", url.Values{"nets": {"0.0.0.0/0"}}); ok {
		t.Error("0.0.0.0/0 accepted")
	}
	if ok, msg := e.post("/settings/acl", url.Values{"nets": {"192.168.7.0/24\n203.0.113.9"}}); !ok || !strings.Contains(msg, "203.0.113.9/32") {
		t.Errorf("acl: %v %s", ok, msg)
	}
	_, body := e.get("/settings")
	_, sec := e.get("/settings/security")
	_, prot := e.get("/settings/protocols")
	body += sec + prot
	if ok, _ := e.post("/settings/security/login", url.Values{"tries": {"1"}, "wait": {"30"}}); ok {
		t.Error("a single attempt accepted")
	}
	if ok, _ := e.post("/settings/security/login", url.Values{"tries": {"3"}, "wait": {"2"}}); !ok {
		t.Error("sign-in limits not saved")
	}
	e.app.Limiter.Fail("x")
	e.app.Limiter.Fail("x")
	if e.app.Limiter.Wait("x") != 0 {
		t.Error("blocked too early")
	}
	for range 5 {
		e.app.Limiter.Fail("x")
	}
	if d := e.app.Limiter.Wait("x"); d < time.Minute || d > 2*time.Minute {
		t.Errorf("block of %s, at most 2 minutes", d)
	}
	for _, want := range []string{"192.168.7.0/24\n203.0.113.9/32", "Protocolli e porte", "0.0.0.0:8853"} {
		if !strings.Contains(body, want) {
			t.Errorf("settings page without %q", want)
		}
	}
	if ok, msg := e.post("/resolution/upstream/add", url.Values{"addrs": {"cloudflare-dns.com (1.1.1.1:853)\ncloudflare-dns.com ([2606:4700:4700::1111]:853)\ndns.google (8.8.8.8)"}}); !ok {
		t.Fatalf("paste Technitium: %s", msg)
	}
	ups, _ := e.app.Store.Upstreams()
	found := map[string]store.Upstream{}
	for _, u := range ups {
		found[u.Name] = u
	}
	if u := found["cloudflare-dns.com"]; u.Proto != store.ProtoDoT || u.Host != u.Name || u.Addrs != "1.1.1.1:853 [2606:4700:4700::1111]:853" {
		t.Errorf("cloudflare: %+v", u)
	}
	if u := found["dns.google"]; u.Proto != store.ProtoDoT {
		t.Errorf("google without port, want the form's protocol: %+v", u)
	}
}

func TestForwarder(t *testing.T) {
	e := newEnv(t)
	get := func(name string) store.Upstream {
		u, _ := e.app.upstreamByName(name)
		return u
	}
	if ok, msg := e.post("/resolution/upstream/add", url.Values{"server": {"https://dns.example.com:8443/dns-query"}, "addrs": {"192.0.2.1 192.0.2.2:444"}, "name": {"Mine"}}); !ok {
		t.Fatal(msg)
	}
	u := get("Mine")
	if u.Proto != store.ProtoDoH || u.Host != "dns.example.com" || u.Path != "/dns-query" || u.Addrs != "192.0.2.1:8443 192.0.2.2:444" || !u.Enabled {
		t.Fatalf("%+v", u)
	}
	// before turning on an encrypted forwarder it is tried
	if ok, msg := e.post("/resolution/upstream/add", url.Values{"server": {"broken.example.com"}, "addrs": {"192.0.2.1"}}); ok || !strings.Contains(msg, "certificate of another server") {
		t.Fatalf("broken forwarder accepted: %s", msg)
	}
	if ok, _ := e.post("/resolution/upstream/add", url.Values{"addrs": {"192.0.2.1"}, "proto": {"doq"}}); ok {
		t.Error("DoQ without server name accepted")
	}
	q := get("Quad9")
	id := strconv.FormatInt(q.ID, 10)
	if ok, msg := e.post("/resolution/upstream/proto", url.Values{"id": {id}, "proto": {"doh"}}); !ok || get("Quad9").Proto != store.ProtoDoH {
		t.Fatalf("protocol change: %s", msg)
	}
	if ok, _ := e.post("/resolution/upstream/proto", url.Values{"id": {id}, "proto": {"bogus"}}); ok {
		t.Error("made-up protocol accepted")
	}
	// Mine (2 addresses) and Quad9, all in DoH: dnsdist, not the DoQ service
	if n, l := resolver.DoHForwarders(e.dir), resolver.LocalForwarders(e.dir); n < 3 || len(l) != 0 {
		t.Errorf("forwarder DoH: %d addresses, %+v", n, l)
	}
	if ok, msg := e.post("/resolution/upstream/delete", url.Values{"id": {strconv.FormatInt(u.ID, 10)}}); !ok || get("Mine").ID != 0 {
		t.Errorf("removal: %s", msg)
	}
}

func TestListenChange(t *testing.T) {
	e := newEnv(t)
	e.app.Listen.Dir = e.dir
	e.app.Listen.Now = listen.Conf{DNS: 53, DoT: 853, HTTP: 80, HTTPS: 443}
	_, body := e.get("/settings/protocols")
	if !strings.Contains(body, `name="dns" value="53"`) {
		t.Fatal("ports form missing")
	}
	if ok, _ := e.post("/settings/listen", url.Values{"dns": {"53"}, "dot": {"853"}, "http": {"443"}, "https": {"443"}}); ok {
		t.Error("duplicate port accepted")
	}
	if ok, _ := e.post("/settings/listen", url.Values{"dns": {"5300"}, "dot": {"853"}, "http": {"80"}, "https": {"443"}}); ok {
		t.Error("internal port accepted")
	}
	p := freePort(t)
	if ok, msg := e.post("/settings/listen", url.Values{"addrs": {""}, "dns": {strconv.Itoa(p)}, "dot": {"853"}, "http": {"80"}, "https": {"443"}}); !ok {
		t.Fatalf("change: %s", msg)
	}
	if _, err := os.Stat(filepath.Join(e.dir, "listen.new")); err != nil {
		t.Fatal("listen.new not written")
	}
	if _, body := e.get("/"); !strings.Contains(body, "/settings/listen/confirm") {
		t.Error("confirmation banner missing")
	}
	if ok, _ := e.post("/settings/listen", url.Values{"dns": {"5353"}, "dot": {"853"}, "http": {"80"}, "https": {"443"}}); ok {
		t.Error("second change accepted with one on trial")
	}
	if ok, _ := e.post("/settings/listen/confirm", nil); !ok {
		t.Error("confirmation")
	}
	if _, ok := listen.GetPending(e.dir); ok {
		t.Error("still on trial")
	}
	os.WriteFile(filepath.Join(e.dir, "listen.status"), []byte("state=error\nreason=dns\n"), 0o644)
	if _, body := e.get("/settings/protocols"); !strings.Contains(body, "il DNS non rispondeva") {
		t.Error("rollback result not shown")
	}
}

// Protocol switches: turn DoT off, turn DNSCrypt on.
func TestProtocols(t *testing.T) {
	e := newEnv(t)
	e.app.Listen.Dir = e.dir
	e.app.Store.SetSetting("server_name", "dns.home.example")
	_, body := e.get("/settings/devices")
	for _, want := range []string{"quic://dns.home.example:8853", "h3://dns.home.example/dns-query", "Stamp DoT"} {
		if !strings.Contains(body, want) {
			t.Errorf("devices without %q", want)
		}
	}
	p := freePort(t)
	form := url.Values{"dns": {"53"}, "dot": {"853"}, "doq": {"8853"}, "doh3": {"443"}, "dnscrypt": {strconv.Itoa(p)}, "http": {"80"}, "https": {"443"},
		"on_doh": {"1"}, "on_doh3": {"1"}, "on_dnscrypt": {"1"}}
	if ok, msg := e.post("/settings/listen", form); !ok {
		t.Fatal(msg)
	}
	b, _ := os.ReadFile(filepath.Join(e.dir, "listen.new"))
	if !strings.Contains(string(b), "\noff=dot,doq\n") || !strings.Contains(string(b), "dnscrypt="+strconv.Itoa(p)) {
		t.Fatalf("listen.new:\n%s", b)
	}
	if _, err := os.Stat(filepath.Join(e.dir, "dnscrypt", "1.cert")); err != nil {
		t.Error("DNSCrypt keys not created before the restart")
	}
	e.app.Listen.Now, _ = listen.Parse(string(b)) // as after the restart
	_, body = e.get("/settings/devices")
	for _, no := range []string{"DNS-over-TLS", "quic://", "Android</b>", `value="tls"`} {
		if strings.Contains(body, no) {
			t.Errorf("protocol off still in Devices: %s", no)
		}
	}
	if !strings.Contains(body, "DNSCrypt") || !strings.Contains(body, "sdns://AQMAAAAAAAAA") {
		t.Error("DNSCrypt stamp missing")
	}
	if code, _ := e.get("/settings/devices/apple.mobileconfig?proto=tls"); code != http.StatusConflict {
		t.Errorf("DoT profile with DoT off: %d", code)
	}
}

func TestProxySettings(t *testing.T) {
	e := newEnv(t)
	if ok, msg := e.post("/settings/protocols/proxy", url.Values{"http": {"10.0.0.5"}, "tcp": {"127.0.0.1"}}); ok || len(e.app.Filter.Proxies(filter.ProxyHTTP)) != 0 {
		t.Errorf("half saved: %s", msg)
	}
	if ok, msg := e.post("/settings/protocols/proxy", url.Values{"http": {"10.0.0.5"}, "tcp": {"192.0.2.7"}}); !ok {
		t.Error(msg)
	}
	if _, b := e.get("/settings/protocols"); !strings.Contains(b, "10.0.0.5/32") || !strings.Contains(b, "192.0.2.7/32") {
		t.Error("proxies not shown")
	}
	// outgoing proxy: it is tried before saving and the password is no longer shown
	px := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	e.app.OutboundTest = "http://lists.example.com/"
	addr := strings.Replace(px.URL, "http://", "http://user:secret@", 1)
	if ok, msg := e.post("/settings/protocols/outbound", url.Values{"proxy": {addr}}); !ok {
		t.Error(msg)
	}
	if _, b := e.get("/settings/protocols"); strings.Contains(b, "secret") || !strings.Contains(b, "user:xxxxx@") {
		t.Error("proxy password in the page")
	}
	px.Close()
	if ok, _ := e.post("/settings/protocols/outbound", url.Values{"proxy": {strings.Replace(addr, "user", "other", 1)}}); ok {
		t.Error("proxy off accepted")
	}
	if ok, _ := e.post("/settings/protocols/outbound", url.Values{"proxy": {""}}); !ok || e.app.Outbound.URL() != nil {
		t.Error("proxy not removed")
	}
}

func TestDoHHelp(t *testing.T) {
	e := newEnv(t)
	p := dohproxy.New("127.0.0.1:1")
	p.Help = e.app.DoHHelp
	h := p.Wrap(e.h)
	get := func(path, accept string) *httptest.ResponseRecorder {
		r := httptest.NewRequest("GET", "https://dns.home.example"+path, nil)
		r.Header.Set("Accept", accept)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}
	if w := get("/dns-query", "text/html,*/*"); w.Code != 200 || !strings.Contains(w.Body.String(), "https://dns.home.example/dns-query") || strings.Contains(w.Body.String(), edition.Version) {
		t.Errorf("%d %s", w.Code, w.Body)
	}
	if w := get("/dns-query/<script>", "text/html"); strings.Contains(w.Body.String(), "<script>") {
		t.Error("unprotected path")
	}
	if w := get("/dns-query?dns=AAAB", "text/html"); w.Code != http.StatusBadGateway { // a real question goes to dnsdist
		t.Errorf("question: %d", w.Code)
	}
	if w := get("/dns-query", "application/dns-message"); w.Code != http.StatusBadGateway {
		t.Errorf("app DNS: %d", w.Code)
	}
	r := httptest.NewRequest("GET", "https://dns.home.example/dns-query", nil)
	w := httptest.NewRecorder()
	dohproxy.Off(e.h).ServeHTTP(w, r)
	if w.Code != 404 {
		t.Errorf("DoH off: %d", w.Code)
	}
}

func freePort(t *testing.T) int {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().(*net.TCPAddr).Port
}

// Query: the chosen type really ends up in the DNS question.
func TestQueryType(t *testing.T) {
	e := newEnv(t)
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	seen := make(chan uint16, 4)
	go func() {
		buf := make([]byte, 1500)
		for {
			n, addr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			q := append([]byte(nil), buf[:n]...)
			// type of the question: after the name (12-byte header)
			i := 12
			for i < n && q[i] != 0 {
				i += int(q[i]) + 1
			}
			seen <- uint16(q[i+1])<<8 | uint16(q[i+2])
			q[2] |= 0x80 // answer, no records
			pc.WriteTo(q, addr)
		}
	}()
	e.app.FilterAddr = pc.LocalAddr().String()
	for typ, num := range map[string]uint16{"MX": 15, "TXT": 16, "AAAA": 28} {
		_, body := e.get("/resolution/query?name=example.com&type=" + typ + "&server=filters")
		if got := <-seen; got != num {
			t.Errorf("%s: question of type %d", typ, got)
		}
		if !strings.Contains(body, `<option selected>`+typ+`</option>`) || !strings.Contains(body, `<span class="badge">`+typ+`</span></h2>`) {
			t.Errorf("%s: page with the wrong type", typ)
		}
	}
}

// Dashboard just started: the status tile is already there, waiting for the
// first check.
func TestHealthFirstCheck(t *testing.T) {
	e := newEnv(t)
	e.app.Health = health.New(nil, nil)
	e.app.Health.Add("dns", "DNS", func(context.Context) (bool, bool, string) { return true, false, "ok" })
	if _, body := e.get("/"); !strings.Contains(body, "Primo controllo in corso") {
		t.Fatal("no status tile before the first check")
	}
	e.app.Health.RunOnce(context.Background())
	if _, body := e.get("/"); strings.Contains(body, "Primo controllo in corso") {
		t.Fatal("waiting tile after the first check")
	}
}

// Certificates page with a Let's Encrypt certificate: automatic or by hand.
func TestCertsRenewPage(t *testing.T) {
	e := newEnv(t)
	up := &tlsui.Provider{ACMEDir: t.TempDir(), OwnDir: t.TempDir()}
	if err := up.Ensure(); err != nil {
		t.Fatal(err)
	}
	e.app.Certs.Live = filepath.Join(up.ACMEDir, "fullchain.pem")
	e.app.Store.SetSetting("cert_source", "acme")
	for _, c := range []struct {
		conf certs.Conf
		want string
	}{
		{certs.Conf{Domain: "dns.example.com", Provider: "hetzner"}, "Si rinnova da solo dal"},
		{certs.Conf{Domain: "dns.example.com", Provider: "hetzner", NoAuto: true}, "Da rinnovare a mano dal"},
		{certs.Conf{Domain: "dns.example.com", Provider: "manual"}, "Da rinnovare a mano dal"},
	} {
		e.app.Certs.SaveConf(c.conf)
		_, body := e.get("/settings/certificates")
		if !strings.Contains(body, c.want) || !strings.Contains(body, "Rinnova adesso") || !strings.Contains(body, "</html>") {
			t.Errorf("%+v: missing %q", c.conf, c.want)
		}
	}
	// without token the request does not start
	e.app.Certs.SaveConf(certs.Conf{Domain: "dns.example.com", Provider: "hetzner"})
	if ok, msg := e.post("/settings/certificates/renew", url.Values{}); ok {
		t.Error("renewal started without token: " + msg)
	}
}

// Zones: import, then undo if the Recursor refuses, and export.
func TestZoneImportExport(t *testing.T) {
	e := newEnv(t)
	imp := func(text string, kv ...string) (bool, string) {
		var buf bytes.Buffer
		mw := multipart.NewWriter(&buf)
		fw, _ := mw.CreateFormFile("file", "z")
		io.WriteString(fw, text)
		for i := 0; i < len(kv); i += 2 {
			mw.WriteField(kv[i], kv[i+1])
		}
		mw.Close()
		req := e.req("POST", "/resolution/zone-import", &buf)
		req.Header.Set("Content-Type", mw.FormDataContentType())
		req.Header.Set("X-Fetch", "1")
		return e.do(req)
	}
	if ok, msg := imp("$ORIGIN home.\nnas A 10.0.0.2\nnas A 10.0.0.2\n"); !ok || !strings.Contains(msg, "importati: 1") {
		t.Fatal(ok, msg)
	}
	if ok, msg := imp("10.0.0.3 nas tv\n10.0.0.9 site.example\n", "zone", "home", "replace", "1"); !ok || !strings.Contains(msg, "importati: 3") {
		t.Fatal(ok, msg)
	}
	recs, _ := e.app.Store.ZoneRecords("home")
	if len(recs) != 2 || recs[0].Value != "10.0.0.3" {
		t.Fatalf("%+v", recs)
	}
	if ok, msg := imp("nosuch\n", "format", "hosts"); ok {
		t.Fatal(msg)
	}
	for u, want := range map[string]string{"?zone=home&f=bind": "nas IN A 10.0.0.3", "?zone=home&f=hosts": "10.0.0.3\tnas.home", "": "site.example"} {
		if code, body := e.get("/resolution/zone-export" + u); code != 200 || !strings.Contains(body, want) {
			t.Fatalf("%s: %d %s", u, code, body)
		}
	}
	if code, _ := e.get("/resolution/zone-export?zone=none"); code != 404 {
		t.Fatal("non-existent zone:", code)
	}
}

// Alerts: the table is saved and the test report follows the choices.
func TestAlertKinds(t *testing.T) {
	e := newEnv(t)
	n := 0
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { n++ }))
	defer srv.Close()
	form := url.Values{"webhook_on": {"1"}, "webhook_url": {srv.URL}, "report_every": {"monthly"}, "report_hour": {"7"}, "k_down_email": {"1"}, "test": {"report"}}
	if ok, msg := e.post("/settings/alerts", form); ok {
		t.Fatal("the report has no channels:", msg)
	}
	form.Set("k_report_other", "1")
	if ok, msg := e.post("/settings/alerts", form); !ok || n != 1 {
		t.Fatal(ok, msg, n)
	}
	c := e.app.Notify.Conf()
	if r := c.Route(notify.Down); !r.Email || r.Other {
		t.Fatalf("%+v", r)
	}
	if c.ReportConf() != (notify.ReportConf{Every: "monthly", Hour: 7}) {
		t.Fatalf("%+v", c.Report)
	}
	form.Set("report_every", "nosuch")
	if ok, _ := e.post("/settings/alerts", form); ok {
		t.Fatal("invalid frequency")
	}
}

// italianTests: the tests check the Italian pages on purpose, while the
// default language is English: without Accept-Language Italian is asked for.
func italianTests(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Accept-Language") == "" {
			r.Header.Set("Accept-Language", "it")
		}
		h.ServeHTTP(w, r)
	})
}

// Without a chosen language (user, cookie, browser) the pages are in English.
func TestDefaultLanguageEnglish(t *testing.T) {
	e := newEnv(t)
	for _, c := range []struct{ accept, want string }{{"", "Username"}, {"de-DE,fr;q=0.8", "Username"}, {"it-IT", "Nome utente"}, {"ro", ""}} {
		rec := httptest.NewRecorder()
		r := httptest.NewRequest("GET", "/login", nil)
		if c.accept != "" {
			r.Header.Set("Accept-Language", c.accept)
		}
		e.app.Handler().ServeHTTP(rec, r)
		if c.want != "" && !strings.Contains(rec.Body.String(), c.want) {
			t.Errorf("Accept-Language %q: missing %q", c.accept, c.want)
		}
	}
}

// Changing the password: the wrong attempts at the current one are counted,
// and after the block not even the right one gets through.
func TestAccountPasswordAttempts(t *testing.T) {
	e := newEnv(t)
	e.cookie = e.addUser("Guest", "viewer")
	try := func(old string) (bool, string) {
		return e.post("/account", url.Values{"old": {old}, "password": {"battery-horse-77"}, "password2": {"battery-horse-77"}})
	}
	for i := range auth.DefaultTries {
		if ok, msg := try("wrong"); ok || !strings.Contains(msg, "password attuale è sbagliata") {
			t.Fatalf("attempt %d: %v %q", i+1, ok, msg)
		}
	}
	if ok, msg := try("horse-battery-9"); ok || !strings.Contains(msg, "troppi tentativi sbagliati") {
		t.Fatalf("not blocked: %v %q", ok, msg)
	}
	e.app.Limiter.OK("u:guest")
	if ok, msg := try("horse-battery-9"); !ok {
		t.Fatalf("after the block: %q", msg)
	}
}

// The port in the DoH addresses: internal, 443 behind a reverse proxy, or the
// one written by hand. DoT and DoQ keep theirs.
func TestPublicPort(t *testing.T) {
	e := newEnv(t)
	e.app.Store.SetSetting("server_name", "dns.home.example")
	e.app.Listen.Now.HTTPS = 8443
	e.app.Listen.Now.DoT, e.app.Listen.Now.DoQ = 853, 8853
	id, err := e.app.Store.SaveDevice(store.Device{Name: "Phone", Ident: "phone-abcd2345", Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	stampOf := func(name string) (addr, host string) {
		for _, s := range e.app.deviceInfo().Stamps {
			if s.Name == name {
				b, _ := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(s.Value, "sdns://"))
				n := int(b[9])
				h := b[9+1+n+1:]
				return string(b[10 : 10+n]), string(h[1 : 1+int(h[0])])
			}
		}
		t.Fatal("no " + name)
		return
	}
	for _, c := range []struct {
		proxy, port, want string
	}{
		{"", "", "dns.home.example:8443"},
		{"10.0.0.5", "", "dns.home.example"},
		{"10.0.0.5", "8444", "dns.home.example:8444"},
		{"", "443", "dns.home.example"},
		{"", "8443", "dns.home.example:8443"},
	} {
		if ok, msg := e.post("/settings/protocols/proxy", url.Values{"http": {c.proxy}, "tcp": {""}, "port": {c.port}}); !ok {
			t.Fatal(msg)
		}
		doh := "https://" + c.want + "/dns-query"
		if _, b := e.get("/settings/devices"); !strings.Contains(b, `data-copy="`+doh+`"`) || !strings.Contains(b, "quic://dns.home.example:8853") {
			t.Errorf("%+v: addresses", c)
		}
		dev := strconv.FormatInt(id, 10)
		if _, b := e.get("/devices/d/" + dev); !strings.Contains(b, doh+"/phone-abcd2345") {
			t.Errorf("%+v: device page", c)
		}
		if _, b := e.get("/settings/devices/policies.json?device=" + dev); !strings.Contains(b, `"`+doh+`/phone-abcd2345"`) {
			t.Errorf("%+v: Firefox: %s", c, b)
		}
		if _, b := e.get("/settings/devices/apple.mobileconfig?proto=https&device=" + dev); !strings.Contains(b, "<string>"+doh+"/phone-abcd2345</string>") || strings.Contains(b, "ServerAddresses") {
			t.Errorf("%+v: profile: %s", c, b)
		}
		// the stamps never have the address of the network card
		for name, want := range map[string]string{"Stamp DoH": c.want, "Stamp DoT": "dns.home.example", "Stamp DoQ": "dns.home.example:8853"} {
			if addr, host := stampOf(name); host != want || addr != "" {
				t.Errorf("%+v: %s %q %q", c, name, addr, host)
			}
		}
	}
	for _, bad := range []string{"0", "65536", "-1", "abc"} {
		if ok, _ := e.post("/settings/protocols/proxy", url.Values{"http": {"10.0.0.9"}, "port": {bad}}); ok || len(e.app.Filter.Proxies(filter.ProxyHTTP)) != 0 {
			t.Errorf("port %q accepted", bad)
		}
	}
	// DoT: name only, no address of the network card
	if _, b := e.get("/settings/devices/apple.mobileconfig?proto=tls"); !strings.Contains(b, "<key>ServerName</key><string>dns.home.example</string>") || strings.Contains(b, "ServerAddresses") {
		t.Errorf("DoT profile: %s", b)
	}
	// without a server name the profile needs the address
	e.app.Store.SetSetting("server_name", "")
	host := e.app.deviceInfo().Host
	if _, b := e.get("/settings/devices/apple.mobileconfig?proto=https"); !strings.Contains(b, "<key>ServerAddresses</key><array><string>"+host+"</string></array>") {
		t.Errorf("profile with only the IP (%s): %s", host, b)
	}
}

// The service status on the dashboard is in the language of the page.
func TestHealthLanguage(t *testing.T) {
	e := newEnv(t)
	hm := health.New(e.app.Store, nil)
	hm.Add("disk", "Disk space", func(context.Context) (bool, bool, string) { return true, false, "3.0 GB free" })
	hm.Add("backup", "Backups", func(context.Context) (bool, bool, string) { return false, true, "no backup on the server" })
	hm.RunOnce(t.Context())
	e.app.Health = hm
	_, b := e.get("/")
	for _, want := range []string{"<b>Spazio su disco</b>", "3.0 GB liberi", "<b>Copie di sicurezza:</b> in avvio: nessuna copia sul server"} {
		if !strings.Contains(b, want) {
			t.Errorf("missing %q", want)
		}
	}
}
