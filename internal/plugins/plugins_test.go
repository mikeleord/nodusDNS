package plugins

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/tetratelabs/wazero"

	"nodusdns/internal/cdb"
)

// buildExample compiles the example plugin plugins/schedule (needs Go).
func buildExample(t *testing.T, manifest string) []byte { return buildPlugin(t, "schedule", manifest) }

// buildPlugin compiles an example plugin from plugins/ and prepares the zip.
func buildPlugin(t *testing.T, name, manifest string) []byte {
	t.Helper()
	gobin := filepath.Join(runtime.GOROOT(), "bin", "go")
	dir := t.TempDir()
	cmd := exec.Command(gobin, "build", "-buildmode=c-shared", "-o", filepath.Join(dir, "plugin.wasm"), ".")
	cmd.Dir = "../../plugins/" + name
	cmd.Env = append(os.Environ(), "GOOS=wasip1", "GOARCH=wasm")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("plugin build: %v\n%s", err, out)
	}
	wasm, _ := os.ReadFile(filepath.Join(dir, "plugin.wasm"))
	if manifest == "" {
		b, _ := os.ReadFile("../../plugins/" + name + "/plugin.json")
		manifest = string(b)
	}
	var buf bytes.Buffer
	z := zip.NewWriter(&buf)
	for name, b := range map[string][]byte{"plugin.json": []byte(manifest), "plugin.wasm": wasm} {
		w, _ := z.Create(name)
		w.Write(b)
	}
	z.Close()
	return buf.Bytes()
}

func TestSchedule(t *testing.T) {
	if testing.Short() {
		t.Skip("builds a plugin")
	}
	zipData := buildExample(t, "")
	out := t.TempDir()
	var alerts int
	m, err := Open(filepath.Join(out, "plugins"), out, Host{
		Services: func() map[string][]string { return map[string][]string{"tiktok": {"tiktok.com", "tiktokcdn.com"}} },
		Totals:   func() (uint64, uint64) { return 10, 2 },
		Alert:    func(context.Context, string, string) error { alerts++; return nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	mf, err := m.Install(zipData)
	if err != nil || mf.ID != "schedule" {
		t.Fatalf("installation: %v %+v", err, mf)
	}
	conf := `{"rules":[{"days":["mon"],"from":"22:00","to":"07:00","services":["tiktok"],"domains":["Example.COM."]}]}`
	if err := m.SetConfig("schedule", conf); err != nil {
		t.Fatal(err)
	}
	if m.SetConfig("schedule", "{broken") == nil {
		t.Error("non-JSON configuration accepted")
	}
	blocked := func(d string) bool {
		ok, err := cdb.Lookup(filepath.Join(out, "plugin_block.cdb"), d)
		if err != nil {
			t.Fatal(err)
		}
		return ok
	}
	at := func(s string) { // Monday 2026-12-07 at s
		tm, _ := time.ParseInLocation("2006-01-02 15:04", s, time.Local)
		m.Now = func() time.Time { return tm }
		m.Tick(context.Background())
	}

	// off: does nothing
	at("2026-12-07 23:00")
	if blocked("tiktok.com") {
		t.Fatal("plugin off but active")
	}
	if m.Enable("schedule", nil) == nil {
		t.Error("turned on without granting the permissions")
	}
	if err := m.Enable("schedule", []string{PermBlock}); err != nil {
		t.Fatal(err)
	}
	at("2026-12-07 23:00") // Monday evening
	if !blocked("tiktok.com") || !blocked("tiktokcdn.com") || !blocked("example.com") {
		p, _ := m.Get("schedule")
		t.Fatalf("Monday 23:00 does not block (%+v)", p)
	}
	at("2026-12-08 06:59") // Tuesday morning: still the Monday rule
	if !blocked("tiktok.com") {
		t.Error("Tuesday 06:59 should block")
	}
	at("2026-12-08 07:00")
	if blocked("tiktok.com") {
		t.Error("Tuesday 07:00 should unblock")
	}
	at("2026-12-07 21:59")
	if blocked("tiktok.com") {
		t.Error("Monday 21:59 should not block")
	}
	if p, _ := m.Get("schedule"); p.LastErr != "" || p.LastRun.IsZero() {
		t.Errorf("state: %+v", p)
	}
	// off: the rules disappear at the next round
	at("2026-12-07 23:00")
	m.Disable("schedule")
	at("2026-12-07 23:00")
	if blocked("tiktok.com") {
		t.Error("off but still blocking")
	}
	if err := m.Remove("schedule"); err != nil || len(m.List()) != 0 {
		t.Errorf("removal: %v", err)
	}
}

// A plugin that asks only for "block" cannot give exceptions or alerts,
// even if its answer contains them; the permissions go in the manifest.
func TestPermissions(t *testing.T) {
	if _, err := ParseManifest([]byte(`{"id":"x1y","permissions":["network"]}`)); err == nil {
		t.Error("unknown permission accepted")
	}
	if _, err := ParseManifest([]byte(`{"id":"../x","permissions":[]}`)); err == nil {
		t.Error("dangerous id accepted")
	}
	m, err := Open(t.TempDir(), t.TempDir(), Host{})
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	if _, err := m.Install([]byte("not a zip")); err == nil || !strings.Contains(err.Error(), "zip") {
		t.Errorf("broken zip: %v", err)
	}
	ri := &runInfo{}
	block, allow := map[string]bool{}, map[string]bool{}
	var svc map[string][]string
	p := Plugin{Manifest: Manifest{ID: "abc"}, State: State{Enabled: true, Granted: []string{PermBlock}}}
	m.apply(context.Background(), p, ri, Output{Block: []string{"a.it"}, Allow: []string{"b.it"}, Alerts: []Alert{{Title: "x"}}}, nil, block, allow, &svc)
	if !block["a.it"] || len(allow) != 0 || len(ri.alerts) != 0 {
		t.Errorf("permissions not respected: block=%v allow=%v alerts=%d", block, allow, len(ri.alerts))
	}
}

// Example plugin summary: counters and statistics hooks, alert at the
// chosen time; without the statistics permission it does not receive the rankings.
func TestSummary(t *testing.T) {
	if testing.Short() {
		t.Skip("builds a plugin")
	}
	zipData := buildPlugin(t, "summary", "")
	var got []string
	m, err := Open(t.TempDir(), t.TempDir(), Host{
		Totals: func() (uint64, uint64) { return 200, 50 },
		Top: func(n int) ([]Entry, []Entry) {
			if n != TopN {
				t.Errorf("rankings of %d rows", n)
			}
			return []Entry{{"example.com", 90}}, []Entry{{"ads.example", 30}, {"tracker.example", 20}}
		},
		Alert: func(_ context.Context, title, text string) error { got = append(got, title+"|"+text); return nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	if _, err := m.Install(zipData); err != nil {
		t.Fatal(err)
	}
	if err := m.SetConfig("summary", `{"time":"21:30","top":1}`); err != nil {
		t.Fatal(err)
	}
	at := func(s string) {
		tm, _ := time.ParseInLocation("2006-01-02 15:04", s, time.Local)
		m.Now = func() time.Time { return tm }
		m.Tick(context.Background())
	}
	if err := m.Enable("summary", []string{PermCounters, PermAlerts}); err == nil {
		t.Fatal("turned on without the stats permission")
	}
	if err := m.Enable("summary", []string{PermCounters, PermStats, PermAlerts}); err != nil {
		t.Fatal(err)
	}
	at("2026-12-07 21:29")
	if len(got) != 0 {
		t.Fatalf("alert out of hours: %v", got)
	}
	at("2026-12-07 21:30")
	want := "Plugin Daily summary: Summary|Queries: 200, blocked: 50 (25.0%).\nMost blocked:\n1. ads.example (30)"
	if len(got) != 1 || got[0] != want {
		t.Fatalf("alert: %q", got)
	}
	// without the statistics permission the input has no rankings
	p, _ := m.Get("summary")
	out, err := m.call(context.Background(), "summary", Input{Hook: "tick", Time: "21:30", Config: json.RawMessage(p.Config),
		Counters: &Counters{Queries: 1, Blocked: 0}})
	if err != nil || len(out.Alerts) != 1 || strings.Contains(out.Alerts[0].Text, "Most blocked") {
		t.Fatalf("without stats: %v %+v", err, out)
	}
}

// Example plugin example-banner: message (banner permission) only in the chosen
// period, cleaned up and removed when the plugin is turned off.
func TestExampleBanner(t *testing.T) {
	if testing.Short() {
		t.Skip("builds a plugin")
	}
	zipData := buildPlugin(t, "example-banner", "")
	m, err := Open(t.TempDir(), t.TempDir(), Host{})
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	if _, err := m.Install(zipData); err != nil {
		t.Fatal(err)
	}
	at := func(s string) {
		tm, _ := time.ParseInLocation("2006-01-02 15:04", s, time.Local)
		m.Now = func() time.Time { return tm }
		m.Tick(context.Background())
	}
	at("2026-12-08 10:00")
	if b := m.Banners(); len(b) != 0 {
		t.Fatalf("message from a plugin that is off: %v", b)
	}
	if err := m.Enable("example-banner", nil); err == nil {
		t.Fatal("turned on without the banner permission")
	}
	if err := m.Enable("example-banner", []string{PermBanner}); err != nil {
		t.Fatal(err)
	}
	m.SetConfig("example-banner", `{"message":"Merry Christmas from nodusDNS! 🎄","from":"12-01","to":"12-31"}`)
	at("2026-12-08 10:00")
	b := m.Banners()
	if len(b) != 1 || b[0].Text != "Merry Christmas from nodusDNS! 🎄" || b[0].Plugin != "Example: message in the panel" {
		t.Fatalf("message: %+v", b)
	}
	if p, _ := m.Get("example-banner"); p.Banner != b[0].Text {
		t.Fatalf("plugin page: %q", p.Banner)
	}
	at("2027-01-02 10:00")
	if b := m.Banners(); len(b) != 0 {
		t.Fatalf("message out of period: %v", b)
	}
	// period going past New Year, text to clean up
	long := strings.Repeat("x", 300)
	m.SetConfig("example-banner", `{"message":"Greetings\n<b>and</b>‮ happy new year `+long+`","from":"12-20","to":"01-06"}`)
	at("2027-01-02 10:00")
	b = m.Banners()
	if len(b) != 1 || strings.ContainsAny(b[0].Text, "\n‮") || !strings.HasPrefix(b[0].Text, "Greetings <b>and</b> happy new year x") ||
		len([]rune(b[0].Text)) != MaxBanner || !strings.HasSuffix(b[0].Text, "…") {
		t.Fatalf("cleaned text: %q (%d)", b[0].Text, len([]rune(b[0].Text)))
	}
	m.Disable("example-banner")
	if b := m.Banners(); len(b) != 0 {
		t.Fatalf("message after turning off: %v", b)
	}
}

// CleanBanner: a single line, spaces and invisible characters removed.
func TestCleanBanner(t *testing.T) {
	for in, want := range map[string]string{
		"  hello\t\tworld \r\n": "hello world",
		"":                      "",
		"a​b":                   "a b",
	} {
		if got := CleanBanner(in); got != want {
			t.Errorf("CleanBanner(%q) = %q, want %q", in, got, want)
		}
	}
}

// stubWasm: minimal WebAssembly module written by hand (no compilation):
// nd_alloc always answers 8192, nd_tick always answers the JSON out.
func stubWasm(out string) []byte {
	uleb := func(v uint64) (b []byte) {
		for {
			c := byte(v & 0x7f)
			if v >>= 7; v != 0 {
				b = append(b, c|0x80)
				continue
			}
			return append(b, c)
		}
	}
	sleb := func(v int64) (b []byte) {
		for {
			c := byte(v & 0x7f)
			v >>= 7
			if (v == 0 && c&0x40 == 0) || (v == -1 && c&0x40 != 0) {
				return append(b, c)
			}
			b = append(b, c|0x80)
		}
	}
	vec := func(items ...[]byte) []byte {
		b := uleb(uint64(len(items)))
		for _, it := range items {
			b = append(b, it...)
		}
		return b
	}
	name := func(s string) []byte { return append(uleb(uint64(len(s))), s...) }
	sect := func(id byte, body []byte) []byte {
		return append(append([]byte{id}, uleb(uint64(len(body)))...), body...)
	}
	cat := func(parts ...[]byte) (b []byte) {
		for _, p := range parts {
			b = append(b, p...)
		}
		return b
	}
	body := func(code []byte) []byte { return cat(uleb(uint64(len(code)+1)), []byte{0}, code) }
	const at = 1024
	mod := []byte{0, 'a', 's', 'm', 1, 0, 0, 0}
	mod = append(mod, sect(1, vec( // types
		[]byte{0x60, 1, 0x7f, 1, 0x7f},       // (i32) -> i32
		[]byte{0x60, 2, 0x7f, 0x7f, 1, 0x7e}, // (i32, i32) -> i64
	))...)
	mod = append(mod, sect(3, vec([]byte{0}, []byte{1}))...) // functions
	mod = append(mod, sect(5, vec([]byte{0, 1}))...)         // memory: 1 page
	mod = append(mod, sect(7, vec(                           // exports
		cat(name("memory"), []byte{2, 0}),
		cat(name("nd_alloc"), []byte{0, 0}),
		cat(name("nd_tick"), []byte{0, 1}),
	))...)
	mod = append(mod, sect(10, vec( // code
		body(cat([]byte{0x41}, sleb(8192), []byte{0x0b})),
		body(cat([]byte{0x42}, sleb(int64(at)<<32|int64(len(out))), []byte{0x0b})),
	))...)
	mod = append(mod, sect(11, vec( // data: the answer at address at
		cat([]byte{0, 0x41}, sleb(at), []byte{0x0b}, name(out)),
	))...)
	return mod
}

// stubZip: "test" plugin with the given permissions and the module stubWasm(out).
func stubZip(t *testing.T, perms []string, out string) []byte {
	t.Helper()
	mf, _ := json.Marshal(Manifest{ID: "test", Name: "Test", Permissions: perms})
	var buf bytes.Buffer
	z := zip.NewWriter(&buf)
	for name, b := range map[string][]byte{"plugin.json": mf, "plugin.wasm": stubWasm(out)} {
		w, _ := z.Create(name)
		w.Write(b)
	}
	z.Close()
	return buf.Bytes()
}

// Turned off or removed while the round is in progress: the round does not leave the banner.
func TestOffDuringRound(t *testing.T) {
	for _, how := range []string{"disable", "remove"} {
		t.Run(how, func(t *testing.T) {
			var m *Manager
			stop := false
			m, err := Open(t.TempDir(), t.TempDir(), Host{
				// called inside Tick, before the plugin: it is "during the round"
				Totals: func() (uint64, uint64) {
					if stop {
						stop = false
						if how == "disable" {
							m.Disable("test")
						} else {
							m.Remove("test")
						}
					}
					return 1, 0
				},
			})
			if err != nil {
				t.Fatal(err)
			}
			defer m.Close()
			perms := []string{PermBanner, PermCounters}
			if _, err := m.Install(stubZip(t, perms, `{"banner":"hello"}`)); err != nil {
				t.Fatal(err)
			}
			if err := m.Enable("test", perms); err != nil {
				t.Fatal(err)
			}
			m.Tick(context.Background())
			if b := m.Banners(); len(b) != 1 || b[0].Text != "hello" {
				t.Fatalf("enabled, banner: %+v", b)
			}
			stop = true
			m.Tick(context.Background())
			if b := m.Banners(); len(b) != 0 {
				t.Fatalf("ghost banner after %s: %+v", how, b)
			}
			m.mu.Lock()
			n := len(m.runs)
			m.mu.Unlock()
			if n != 0 {
				t.Fatalf("entries left in runs: %d", n)
			}
			if inMods(m, "test") {
				t.Fatal("turned off or removed during the round: the module is in m.mods")
			}
		})
	}
}

// Rounds started together (minute + Plugins page): they queue, the limit
// of MaxAlerts alerts per hour holds, and turning off while they run leaves no banner.
func TestConcurrentRounds(t *testing.T) {
	var mu sync.Mutex
	alerts := 0
	m, err := Open(t.TempDir(), t.TempDir(), Host{
		Alert: func(context.Context, string, string) error {
			mu.Lock()
			alerts++
			mu.Unlock()
			return nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	perms := []string{PermAlerts, PermBanner}
	if _, err := m.Install(stubZip(t, perms, `{"alerts":[{"title":"t","text":"x"}],"banner":"hello"}`)); err != nil {
		t.Fatal(err)
	}
	if err := m.Enable("test", perms); err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func() { defer wg.Done(); m.Tick(context.Background()) }()
	}
	wg.Wait()
	if alerts != MaxAlerts {
		t.Fatalf("alerts sent: %d, the limit is %d an hour", alerts, MaxAlerts)
	}
	// turn off while other rounds are in progress or queued
	for i := 0; i < 10; i++ {
		wg.Add(1)
		go func() { defer wg.Done(); m.Tick(context.Background()) }()
	}
	m.Disable("test")
	wg.Wait()
	if b := m.Banners(); len(b) != 0 {
		t.Fatalf("banner of a plugin that is off: %+v", b)
	}
}

// While a plugin compiles (first round after start) Banners, List and Get
// answer at once; two rounds together compile only once.
func TestCompileOutsideLock(t *testing.T) {
	dir, out := t.TempDir(), t.TempDir()
	m0, err := Open(dir, out, Host{})
	if err != nil {
		t.Fatal(err)
	}
	perms := []string{PermBanner}
	if _, err := m0.Install(stubZip(t, perms, `{"banner":"hello"}`)); err != nil {
		t.Fatal(err)
	}
	if err := m0.Enable("test", perms); err != nil {
		t.Fatal(err)
	}
	m0.Close()

	// as after a restart: the plugin is there, the module is not compiled yet
	m, err := Open(dir, out, Host{})
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	var mu sync.Mutex
	compiles := 0
	started, release := make(chan struct{}, 4), make(chan struct{})
	m.compileFn = func(ctx context.Context, wasm []byte) (wazero.CompiledModule, error) {
		mu.Lock()
		compiles++
		mu.Unlock()
		started <- struct{}{}
		<-release // slow compilation
		return m.rt.CompileModule(ctx, wasm)
	}
	var wg sync.WaitGroup
	wg.Add(2)
	go func() { defer wg.Done(); m.Tick(context.Background()) }()
	<-started
	go func() { defer wg.Done(); m.module(context.Background(), "test") }()

	done := make(chan struct{})
	go func() {
		m.Banners()
		m.List()
		m.Get("test")
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		close(release)
		wg.Wait()
		<-done
		t.Fatal("Banners/List/Get blocked during the build")
	}
	close(release)
	wg.Wait()
	if compiles != 1 {
		t.Fatalf("builds: %d, want one", compiles)
	}
	if b := m.Banners(); len(b) != 1 || b[0].Text != "hello" {
		t.Fatalf("banner after the build: %+v", b)
	}
}

// With the context expired the compilation gives an error and leaves no modules.
func TestCompileExpired(t *testing.T) {
	dir, out := t.TempDir(), t.TempDir()
	m0, err := Open(dir, out, Host{})
	if err != nil {
		t.Fatal(err)
	}
	perms := []string{PermBanner}
	if _, err := m0.Install(stubZip(t, perms, `{"banner":"hello"}`)); err != nil {
		t.Fatal(err)
	}
	if err := m0.Enable("test", perms); err != nil {
		t.Fatal(err)
	}
	m0.Close()

	m, err := Open(dir, out, Host{})
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := m.module(ctx, "test"); err == nil {
		t.Fatal("build with expired context: no error")
	}
	// expires during the compilation
	ctx, cancel = context.WithCancel(context.Background())
	m.compileFn = func(c context.Context, wasm []byte) (wazero.CompiledModule, error) {
		cm, err := m.rt.CompileModule(c, wasm)
		cancel()
		return cm, err
	}
	if _, err := m.module(ctx, "test"); err == nil {
		t.Fatal("context expired during the build: no error")
	}
	m.mu.Lock()
	n := len(m.mods)
	m.mu.Unlock()
	if n != 0 {
		t.Fatalf("modules left in mods: %d", n)
	}
	// the next round, with a good context, compiles and works
	m.compileFn = m.rt.CompileModule
	m.Tick(context.Background())
	if b := m.Banners(); len(b) != 1 || b[0].Text != "hello" {
		t.Fatalf("banner: %+v", b)
	}
}

// Install does not keep the module of a plugin turned off (it is always installed
// off): the first round after turning on compiles, the next rounds do not.
func TestCompileOnlyWhenNeeded(t *testing.T) {
	m, err := Open(t.TempDir(), t.TempDir(), Host{})
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	compiles := 0
	m.compileFn = func(ctx context.Context, wasm []byte) (wazero.CompiledModule, error) {
		compiles++
		return m.rt.CompileModule(ctx, wasm)
	}
	perms := []string{PermBanner}
	if _, err := m.Install(stubZip(t, perms, `{"banner":"one"}`)); err != nil {
		t.Fatal(err)
	}
	if err := m.Enable("test", perms); err != nil {
		t.Fatal(err)
	}
	m.Tick(context.Background())
	m.Tick(context.Background())
	if compiles != 2 {
		t.Fatalf("builds: %d, want 2 (check and first round)", compiles)
	}
	// update: the new module replaces the old one
	if _, err := m.Install(stubZip(t, perms, `{"banner":"two"}`)); err != nil {
		t.Fatal(err)
	}
	if err := m.Enable("test", perms); err != nil {
		t.Fatal(err)
	}
	m.Tick(context.Background())
	if b := m.Banners(); len(b) != 1 || b[0].Text != "two" || compiles != 4 {
		t.Fatalf("after the update: banner %+v, builds %d", b, compiles)
	}
}

// inMods: the module of id is in m.mods.
func inMods(m *Manager, id string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.mods[id] != nil
}

// closed: cm was closed (wazero no longer instantiates it).
func closed(m *Manager, cm wazero.CompiledModule) bool {
	mod, err := m.rt.InstantiateModule(context.Background(), cm, wazero.NewModuleConfig().WithName(""))
	if err != nil {
		return true
	}
	mod.Close(context.Background())
	return false
}

// (A3, i) Turned off: the compiled module leaves m.mods and is closed.
func TestOffFreesModule(t *testing.T) {
	m, err := Open(t.TempDir(), t.TempDir(), Host{})
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	perms := []string{PermBanner}
	if _, err := m.Install(stubZip(t, perms, `{"banner":"hello"}`)); err != nil {
		t.Fatal(err)
	}
	if err := m.Enable("test", perms); err != nil {
		t.Fatal(err)
	}
	m.Tick(context.Background())
	m.mu.Lock()
	cm := m.mods["test"]
	m.mu.Unlock()
	if cm == nil {
		t.Fatal("turned on after a round: module not built")
	}
	if err := m.Disable("test"); err != nil {
		t.Fatal(err)
	}
	if inMods(m, "test") {
		t.Fatal("off: the module is still in m.mods")
	}
	if !closed(m, cm) {
		t.Fatal("off: the module was not closed")
	}
	// turned on again: the round recompiles and works
	if err := m.Enable("test", perms); err != nil {
		t.Fatal(err)
	}
	m.Tick(context.Background())
	if b := m.Banners(); len(b) != 1 || b[0].Text != "hello" {
		t.Fatalf("turned on again, banner: %+v", b)
	}
}

// (A3, ii) Installing (or updating) a plugin, which stays off, leaves no
// modules in m.mods; the update also closes the module of the old version.
func TestInstallOffWithoutModule(t *testing.T) {
	m, err := Open(t.TempDir(), t.TempDir(), Host{})
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	perms := []string{PermBanner}
	if _, err := m.Install(stubZip(t, perms, `{"banner":"one"}`)); err != nil {
		t.Fatal(err)
	}
	if inMods(m, "test") {
		t.Fatal("installed off: the module is in m.mods")
	}
	if err := m.Enable("test", perms); err != nil {
		t.Fatal(err)
	}
	m.Tick(context.Background())
	m.mu.Lock()
	old := m.mods["test"]
	m.mu.Unlock()
	if _, err := m.Install(stubZip(t, perms, `{"banner":"two"}`)); err != nil {
		t.Fatal(err)
	}
	if inMods(m, "test") {
		t.Fatal("updated (off): the module is in m.mods")
	}
	if old == nil || !closed(m, old) {
		t.Fatal("updated: the module of the old version was not closed")
	}
}

// (A3, iii) Turned off, removed or updated while the round is using it (between
// module and InstantiateModule, from another goroutine): the round ends without
// errors and the old module is closed only when the round is over. The calls do not
// stay blocked by the round in progress.
func TestCloseDuringRound(t *testing.T) {
	for _, how := range []string{"disable", "remove", "update"} {
		t.Run(how, func(t *testing.T) {
			m, err := Open(t.TempDir(), t.TempDir(), Host{})
			if err != nil {
				t.Fatal(err)
			}
			defer m.Close()
			perms := []string{PermBanner}
			if _, err := m.Install(stubZip(t, perms, `{"banner":"one"}`)); err != nil {
				t.Fatal(err)
			}
			if err := m.Enable("test", perms); err != nil {
				t.Fatal(err)
			}
			m.Tick(context.Background()) // compiles
			var used wazero.CompiledModule
			var closedInRound bool
			m.beforeInstantiate = func(id string, cm wazero.CompiledModule) {
				if used != nil {
					return
				}
				used = cm
				done := make(chan error, 1)
				go func() {
					switch how {
					case "disable":
						done <- m.Disable("test")
					case "remove":
						done <- m.Remove("test")
					default:
						_, err := m.Install(stubZip(t, perms, `{"banner":"two"}`))
						done <- err
					}
				}()
				select {
				case err := <-done:
					if err != nil {
						t.Errorf("%s: %v", how, err)
					}
				case <-time.After(5 * time.Second):
					t.Errorf("%s blocked by the running round", how)
					return
				}
				closedInRound = closed(m, cm)
			}
			var logBuf bytes.Buffer
			var logMu sync.Mutex
			log.SetOutput(writerFunc(func(p []byte) (int, error) {
				logMu.Lock()
				defer logMu.Unlock()
				return logBuf.Write(p)
			}))
			defer log.SetOutput(os.Stderr)
			m.Tick(context.Background())
			log.SetOutput(os.Stderr)
			if used == nil {
				t.Fatal("the round did not call the plugin")
			}
			if closedInRound {
				t.Error("module closed while the round was using it")
			}
			logMu.Lock()
			l := logBuf.String()
			logMu.Unlock()
			if strings.Contains(l, "plugin test:") {
				t.Errorf("error in the round: %s", l)
			}
			if !closed(m, used) {
				t.Error("round finished, the old module is still in memory")
			}
			if inMods(m, "test") {
				t.Error("off, removed or updated: the module is in m.mods")
			}
		})
	}
}

type writerFunc func([]byte) (int, error)

func (f writerFunc) Write(p []byte) (int, error) { return f(p) }

// counterZip: test plugin testdata/counter (banner "round N", where N
// is the number of rounds made by the same instance).
func counterZip(t *testing.T) []byte {
	t.Helper()
	gobin := filepath.Join(runtime.GOROOT(), "bin", "go")
	dir := t.TempDir()
	cmd := exec.Command(gobin, "build", "-buildmode=c-shared", "-o", filepath.Join(dir, "plugin.wasm"), ".")
	cmd.Dir = "testdata/counter"
	cmd.Env = append(os.Environ(), "GOOS=wasip1", "GOARCH=wasm")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("plugin build: %v\n%s", err, out)
	}
	wasm, _ := os.ReadFile(filepath.Join(dir, "plugin.wasm"))
	mf, _ := json.Marshal(Manifest{ID: "counter", Name: "Counter", Permissions: []string{PermBanner}})
	var buf bytes.Buffer
	z := zip.NewWriter(&buf)
	for name, b := range map[string][]byte{"plugin.json": mf, "plugin.wasm": wasm} {
		w, _ := z.Create(name)
		w.Write(b)
	}
	z.Close()
	return buf.Bytes()
}

// (B1) The instance stays alive from one round to the next (the plugin runtime
// starts only once) and is recreated only after an error (trap or
// timeout); turned off, removed or updated, the instance is closed.
func TestInstanceReused(t *testing.T) {
	if testing.Short() {
		t.Skip("builds a plugin")
	}
	zipData := counterZip(t)
	m, err := Open(t.TempDir(), t.TempDir(), Host{})
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	if _, err := m.Install(zipData); err != nil {
		t.Fatal(err)
	}
	perms := []string{PermBanner}
	if err := m.Enable("counter", perms); err != nil {
		t.Fatal(err)
	}
	round := func(want string) {
		t.Helper()
		m.Tick(context.Background())
		p, _ := m.Get("counter")
		if want == "" {
			if p.LastErr == "" {
				t.Fatalf("round without error, banner %q", p.Banner)
			}
			return
		}
		if p.LastErr != "" || p.Banner != want {
			t.Fatalf("banner %q (error %q), want %q", p.Banner, p.LastErr, want)
		}
	}
	for i := 1; i <= 5; i++ {
		round("round " + strconv.Itoa(i))
	}
	// trap: the round gives an error, the next one starts from a new instance
	m.SetConfig("counter", `{"trap":true}`)
	round("")
	m.SetConfig("counter", `{}`)
	round("round 1")
	round("round 2")
	// timeout: as above
	setCallTimeout(m, 300*time.Millisecond)
	m.SetConfig("counter", `{"slow":true}`)
	round("")
	m.SetConfig("counter", `{}`)
	round("round 1")
	// turned off: the instance closes at once (no round in progress)
	if n := instances(m); n != 1 {
		t.Fatalf("live instances: %d, want 1", n)
	}
	m.Disable("counter")
	if n := instances(m); n != 0 {
		t.Fatalf("off: live instances %d", n)
	}
	m.Enable("counter", perms)
	round("round 1")
	// updated: the new version starts from zero
	if _, err := m.Install(zipData); err != nil {
		t.Fatal(err)
	}
	if n := instances(m); n != 0 {
		t.Fatalf("updated: live instances %d", n)
	}
	m.Enable("counter", perms)
	round("round 1")
	round("round 2")
	// removed
	m.Remove("counter")
	if n := instances(m); n != 0 {
		t.Fatalf("removed: live instances %d", n)
	}
}
