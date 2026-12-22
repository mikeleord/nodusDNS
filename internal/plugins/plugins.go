// Package plugins: WebAssembly extensions (wazero) loaded from the
// Settings › Plugins page.
//
// A plugin is a .zip file with plugin.json (manifest) and plugin.wasm. It runs in
// a sandbox: no files, no network, no environment variables, limited memory
// and time. It receives only what the granted permissions give it and
// never sees the single DNS queries or the device addresses.
//
// Each enabled plugin has an instance that stays alive from one round to the next: the
// plugin runtime (for example the Go one) starts only once. It is
// recreated after an error (trap, timeout, bad answer) and closed
// when the plugin is turned off, removed or updated.
//
// Engine: the wazero compiler needs executable memory, which
// MemoryDenyWriteExecute (nodusdns.service) forbids; in that case the
// interpreter is used. The compiler is never forced: under MDWE it makes the
// runtime creation panic.
//
// Hooks (every minute, function nd_tick):
//   - query: domains or services to block and exceptions, which become
//     plugin_block.cdb / plugin_allow.cdb and dnsdist applies to every query
//     (and to answers: an alias to a blocked domain is blocked);
//   - counters: the totals (queries and blocked);
//   - statistics: rankings of the most queried and most blocked domains,
//     aggregated since start, without addresses or times of single queries;
//   - alerts: messages sent on the channels of Settings › Alerts.
//
// Interface (see docs/plugin.md): the module exports nd_alloc(n) -> ptr and
// nd_tick(ptr, n) -> (ptr<<32 | n); input and output are JSON.
package plugins

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/tetratelabs/wazero"
	"github.com/tetratelabs/wazero/api"
	"github.com/tetratelabs/wazero/imports/wasi_snapshot_preview1"

	"nodusdns/internal/cdb"
)

// Permissions a plugin can ask for.
const (
	PermBlock    = "block"    // add blocked domains or services
	PermAllow    = "allow"    // add exceptions (unblock)
	PermCounters = "counters" // read the totals of queries and blocked
	PermStats    = "stats"    // read the domain rankings
	PermAlerts   = "alerts"   // send alerts
	PermBanner   = "banner"   // show a short message in the panel
)

// PermNames: description of the permissions, as the administrator sees it.
var PermNames = map[string]string{
	PermBlock:    "Block domains and services",
	PermAllow:    "Unblock domains (exceptions)",
	PermCounters: "Read the totals of requests and blocked ones (never the domains)",
	PermStats:    "Read the rankings of the most requested and blocked domains (never the devices)",
	PermAlerts:   "Send alerts on the configured channels",
	PermBanner:   "Show a short message on the sign-in page and the dashboard (also to people who are not signed in)",
}

// Sandbox limits.
const (
	MaxZip = 20 << 20 // uploaded file
	// MaxMemPages: maximum linear memory of each plugin (64 MiB). With the
	// reused instance the memory does not shrink between one round and the next:
	// a Go plugin uses about 3.3 MB, a TinyGo one about 0.5 MB.
	MaxMemPages = 1024
	MaxOutput   = 1 << 20 // JSON answer
	MaxDomains  = 10000   // domains per plugin and per list
	MaxAlerts   = 5       // alerts per plugin per hour
	MaxBanner   = 200     // characters of the message (banner permission)
	CallTimeout = 2 * time.Second
	// CompileTimeout: maximum time to compile a plugin.wasm
	// (at installation and at the first round after start).
	CompileTimeout = 30 * time.Second
)

// Manifest: plugin.json.
type Manifest struct {
	ID          string          `json:"id"`
	Name        string          `json:"name"`
	Version     string          `json:"version"`
	Description string          `json:"description"`
	Author      string          `json:"author"`
	Permissions []string        `json:"permissions"`
	Config      json.RawMessage `json:"config"` // default
}

// State: choices of the administrator (state.json).
type State struct {
	Enabled bool     `json:"enabled"`
	Granted []string `json:"granted_permissions"`
}

// Plugin: an installed plugin, as the page shows it.
type Plugin struct {
	Manifest
	State
	Config  string // configuration in use (JSON)
	LastRun time.Time
	LastErr string
	Blocks  int // domains it blocks now
	Allows  int
	Banner  string // message shown now (banner permission)
	// Official: official module, inside the binary (official.go)
	Official bool
	// OldWasm: official module with an old plugin.wasm of the
	// same id next to it, which is not used
	OldWasm bool
}

// Has: permission p was granted.
func (p Plugin) Has(perm string) bool {
	for _, g := range p.Granted {
		if g == perm {
			return true
		}
	}
	return false
}

// Host: what the manager uses from the rest of the app.
type Host struct {
	Services func() map[string][]string                          // service -> domains
	Totals   func() (all, blocked uint64)                        // counters since start
	Top      func(n int) (queried, blocked []Entry)              // rankings since start
	Alert    func(ctx context.Context, title, text string) error // alert channels
	Normal   func(string) (string, bool)                         // normalises a domain
}

// Manager: plugins installed in Dir; the files for dnsdist go to OutDir.
type Manager struct {
	Dir, OutDir string
	Host        Host
	Now         func() time.Time

	// Lock order, always the same: tickMu → compMu → mu (Tick holds
	// tickMu and, inside module, takes compMu and then mu; Install takes compMu
	// and then mu). Nobody takes tickMu while holding compMu or mu, except with
	// TryLock (closeRetired), which never waits and cannot deadlock.
	//
	// tickMu queues the rounds: the one of the minute (Run) and those started
	// from the Plugins page never run together. Whoever holds it is the only one who
	// can use a compiled module: closing one is safe only while holding it.
	tickMu sync.Mutex
	// compMu queues the compilations (Install and first round), so the
	// same plugin is not compiled twice at the same time. It must be taken before mu and
	// never while holding mu: Get, List and Banners do not wait for a compilation.
	compMu sync.Mutex
	mu     sync.Mutex
	// compileFn compiles a module (m.rt.CompileModule; the tests change it)
	compileFn func(context.Context, []byte) (wazero.CompiledModule, error)
	// beforeInstantiate, if set, is called by call between module and
	// InstantiateModule (only for tests: the point where the module is in use)
	beforeInstantiate func(id string, cm wazero.CompiledModule)
	rt                wazero.Runtime
	cache             wazero.CompilationCache
	mods              map[string]wazero.CompiledModule // enabled plugins only
	// retired: modules removed from mods (plugin turned off, removed or updated) that
	// a round in progress may still use; closeRetired closes them. Under mu.
	retired []wazero.CompiledModule
	// insts: live instance of each enabled plugin, reused from one round to
	// the next. Used and changed only while holding tickMu (Tick and
	// closeRetiredLocked).
	insts map[string]*instance
	// callTimeout: maximum time of a round (CallTimeout; the tests change it)
	callTimeout time.Duration
	// Engine: wazero engine in use and why (for the log)
	Engine  string
	runs    map[string]*runInfo
	lastOut [2]string // last content written to block/allow
}

// errOff: the plugin was turned off or removed before the round called it.
var errOff = errors.New("plugin off")

// instance: live instance of a plugin and the compiled module it comes from.
type instance struct {
	cm  wazero.CompiledModule
	mod api.Module
}

type runInfo struct {
	at     time.Time
	err    string
	blocks int
	allows int
	alerts []time.Time
	banner string
	name   string
}

var idRe = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{1,30}[a-z0-9]$`)

// Open prepares the manager (the folder is created if missing).
func Open(dir, outDir string, h Host) (*Manager, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	ctx := context.Background()
	cache := wazero.NewCompilationCache()
	cfg, engine := engineConfig()
	log.Printf("plugin: wazero engine: %s", engine)
	rt := wazero.NewRuntimeWithConfig(ctx, cfg.
		WithMemoryLimitPages(MaxMemPages).
		WithCloseOnContextDone(true).
		WithCompilationCache(cache))
	if _, err := wasi_snapshot_preview1.Instantiate(ctx, rt); err != nil {
		return nil, err
	}
	m := &Manager{Dir: dir, OutDir: outDir, Host: h, Now: time.Now, rt: rt, cache: cache,
		mods: map[string]wazero.CompiledModule{}, runs: map[string]*runInfo{},
		insts: map[string]*instance{}, callTimeout: CallTimeout, Engine: engine}
	m.compileFn = rt.CompileModule
	for _, id := range officialIDs() {
		if m.oldWasm(id) {
			log.Printf("plugin: %s is an official module; the plugin.wasm with the same name in %s is not used: remove it from Settings › Plugins", id, m.pdir(id))
		}
	}
	// the files for dnsdist always exist (even empty)
	if err := m.writeLists(nil, nil); err != nil {
		return nil, err
	}
	return m, nil
}

// Close frees the runtime.
func (m *Manager) Close() error { return m.rt.Close(context.Background()) }

func (m *Manager) pdir(id string) string { return filepath.Join(m.Dir, id) }

// List: installed plugins, in name order.
func (m *Manager) List() []Plugin {
	ents, _ := os.ReadDir(m.Dir)
	var out []Plugin
	seen := map[string]bool{}
	for _, e := range ents {
		if p, err := m.Get(e.Name()); err == nil {
			out = append(out, p)
			seen[p.ID] = true
		}
	}
	for _, id := range officialIDs() {
		if p, err := m.Get(id); err == nil && !seen[id] {
			out = append(out, p)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// Get: an installed plugin.
func (m *Manager) Get(id string) (Plugin, error) {
	var p Plugin
	if !idRe.MatchString(id) {
		return p, errors.New("unknown plugin")
	}
	if mod := officialModule(id); mod != nil {
		p.Manifest = mod.Manifest()
		p.Official = true
		p.OldWasm = m.oldWasm(id)
	} else {
		b, err := os.ReadFile(filepath.Join(m.pdir(id), "plugin.json"))
		if err != nil {
			return p, errors.New("unknown plugin")
		}
		if err := json.Unmarshal(b, &p.Manifest); err != nil {
			return p, err
		}
	}
	if b, err := os.ReadFile(filepath.Join(m.pdir(id), "state.json")); err == nil {
		json.Unmarshal(b, &p.State)
	}
	p.Config = "{}"
	if b, err := os.ReadFile(filepath.Join(m.pdir(id), "config.json")); err == nil {
		p.Config = string(b)
	} else if len(p.Manifest.Config) > 0 {
		p.Config = string(p.Manifest.Config)
	}
	m.mu.Lock()
	if r := m.runs[id]; r != nil {
		p.LastRun, p.LastErr, p.Blocks, p.Allows, p.Banner = r.at, r.err, r.blocks, r.allows, r.banner
	}
	m.mu.Unlock()
	return p, nil
}

// ParseManifest checks the manifest.
func ParseManifest(b []byte) (Manifest, error) {
	var mf Manifest
	if err := json.Unmarshal(b, &mf); err != nil {
		return mf, fmt.Errorf("invalid plugin.json: %w", err)
	}
	if !idRe.MatchString(mf.ID) {
		return mf, errors.New("plugin.json: invalid id (3-32 characters: a-z, 0-9, -)")
	}
	if strings.TrimSpace(mf.Name) == "" {
		mf.Name = mf.ID
	}
	seen := map[string]bool{}
	for _, p := range mf.Permissions {
		if _, ok := PermNames[p]; !ok {
			return mf, fmt.Errorf("plugin.json: unknown permission %q", p)
		}
		if seen[p] {
			return mf, fmt.Errorf("plugin.json: permission %q repeated", p)
		}
		seen[p] = true
	}
	if len(mf.Config) > 0 && !json.Valid(mf.Config) {
		return mf, errors.New("plugin.json: invalid default configuration")
	}
	return mf, nil
}

// Install reads the zip (plugin.json + plugin.wasm) and installs the plugin,
// turned off. A plugin with the same id is updated: it stays off until
// the administrator turns it back on (the permissions might have changed).
func (m *Manager) Install(data []byte) (Manifest, error) {
	var mf Manifest
	if len(data) > MaxZip {
		return mf, fmt.Errorf("file too large (at most %d MB)", MaxZip>>20)
	}
	zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		return mf, errors.New("a .zip file with plugin.json and plugin.wasm is needed")
	}
	files := map[string][]byte{}
	for _, f := range zr.File {
		name := filepath.Base(f.Name)
		if name != "plugin.json" && name != "plugin.wasm" {
			continue
		}
		rc, err := f.Open()
		if err != nil {
			return mf, err
		}
		b, err := io.ReadAll(io.LimitReader(rc, MaxZip+1))
		rc.Close()
		if err != nil {
			return mf, err
		}
		if len(b) > MaxZip {
			return mf, errors.New("plugin.wasm too large")
		}
		files[name] = b
	}
	if files["plugin.json"] == nil || files["plugin.wasm"] == nil {
		return mf, errors.New("plugin.json or plugin.wasm missing from the zip")
	}
	if mf, err = ParseManifest(files["plugin.json"]); err != nil {
		return mf, err
	}
	if officialModule(mf.ID) != nil {
		return mf, fmt.Errorf("«%s» is the name of an official nodusDNS module, already included: turn it on from the list", mf.ID)
	}
	wasm := files["plugin.wasm"]
	// last, without lock: closes the old version if no round uses it
	defer m.closeRetired()
	// compMu until the end: a first round compiling the old version
	// cannot put its module back into m.mods after this.
	m.compMu.Lock()
	defer m.compMu.Unlock()
	cm, err := m.compile(context.Background(), wasm)
	if err != nil {
		return mf, fmt.Errorf("invalid plugin.wasm: %w", err)
	}
	exp := cm.ExportedFunctions()
	if exp["nd_alloc"] == nil || exp["nd_tick"] == nil {
		cm.Close(context.Background())
		return mf, errors.New("plugin.wasm does not export nd_alloc and nd_tick (see docs/plugin.md)")
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	dir := m.pdir(mf.ID)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		cm.Close(context.Background())
		return mf, err
	}
	for name, b := range map[string][]byte{"plugin.json": files["plugin.json"], "plugin.wasm": wasm} {
		if err := os.WriteFile(filepath.Join(dir, name), b, 0o600); err != nil {
			cm.Close(context.Background())
			return mf, err
		}
	}
	m.saveState(mf.ID, State{})
	// the old version leaves m.mods; it is closed when no round uses it
	m.retireLocked(mf.ID)
	if m.enabledLocked(mf.ID) {
		// enabled: the module compiled for the check stays, the first round
		// does not recompile
		m.mods[mf.ID] = cm
	} else {
		// off (the normal case: it is installed off): no module in
		// memory until it is turned on. cm has just been compiled and no round
		// knows it: it is closed at once.
		cm.Close(context.Background())
	}
	delete(m.runs, mf.ID)
	return mf, nil
}

// retireLocked removes the module of id from m.mods and puts it among those to
// close (closeRetired). It must be called with m.mu held.
func (m *Manager) retireLocked(id string) {
	if cm := m.mods[id]; cm != nil {
		delete(m.mods, id)
		m.retired = append(m.retired, cm)
	}
}

// closeRetired closes the modules removed from m.mods, but only if no round is
// in progress: with TryLock it never waits (a web handler does not stay stuck and it
// can be called even from inside a round). If a round is in progress it closes them itself
// when it ends (Tick). It must be called without holding compMu or mu.
func (m *Manager) closeRetired() {
	// the loop covers a module retired while someone else was holding
	// tickMu: whoever releases it checks again
	for m.hasRetired() && m.tickMu.TryLock() {
		m.closeRetiredLocked()
		m.tickMu.Unlock()
	}
}

func (m *Manager) hasRetired() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.retired) > 0
}

// closeRetiredLocked: it must be called with tickMu held (no round in progress).
// It also closes the instances born from the removed modules.
func (m *Manager) closeRetiredLocked() {
	m.mu.Lock()
	r := m.retired
	m.retired = nil
	m.mu.Unlock()
	for _, cm := range r {
		for id, it := range m.insts {
			if it.cm == cm {
				m.dropInstance(id)
			}
		}
		cm.Close(context.Background())
	}
}

// dropInstance closes the instance of id; the next round creates a new one.
// It must be called with tickMu held.
func (m *Manager) dropInstance(id string) {
	if it := m.insts[id]; it != nil {
		it.mod.Close(context.Background())
		delete(m.insts, id)
	}
}

func (m *Manager) saveState(id string, st State) error {
	// official modules have no folder until they are touched
	if err := os.MkdirAll(m.pdir(id), 0o700); err != nil {
		return err
	}
	b, _ := json.MarshalIndent(st, "", "  ")
	return os.WriteFile(filepath.Join(m.pdir(id), "state.json"), b, 0o600)
}

// Enable turns the plugin on: granted must contain all the permissions it
// asks for. An official module already has its permissions (it is part of nodusDNS).
func (m *Manager) Enable(id string, granted []string) error {
	p, err := m.Get(id)
	if err != nil {
		return err
	}
	if p.Official {
		granted = p.Permissions
	}
	ok := map[string]bool{}
	for _, g := range granted {
		ok[g] = true
	}
	for _, need := range p.Permissions {
		if !ok[need] {
			return fmt.Errorf("to turn it on you must grant the «%s» permission", PermNames[need])
		}
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.saveState(id, State{Enabled: true, Granted: append([]string{}, p.Permissions...)})
}

// Disable turns the plugin off (its rules disappear at the next round) and
// frees its compiled module (at once, or at the end of the round in progress).
func (m *Manager) Disable(id string) error {
	if _, err := m.Get(id); err != nil {
		return err
	}
	defer m.closeRetired() // after releasing mu
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.runs, id)
	err := m.saveState(id, State{})
	m.retireLocked(id)
	stopOfficial(id)
	return err
}

// SetConfig saves the configuration (valid JSON, at most 64 KB).
func (m *Manager) SetConfig(id, conf string) error {
	if _, err := m.Get(id); err != nil {
		return err
	}
	conf = strings.TrimSpace(conf)
	if len(conf) > 64<<10 {
		return errors.New("configuration too long")
	}
	if !json.Valid([]byte(conf)) {
		return errors.New("the configuration is not valid JSON")
	}
	if err := os.MkdirAll(m.pdir(id), 0o700); err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(m.pdir(id), "config.json"), []byte(conf), 0o600)
}

// Remove uninstalls the plugin. An official module is not removed (it is
// turned off): Remove removes only the old WASM plugin with the same id, if any,
// and leaves the state and configuration of the module.
func (m *Manager) Remove(id string) error {
	p, err := m.Get(id)
	if err != nil {
		return err
	}
	if p.Official {
		if !p.OldWasm {
			return errors.New("it is an official module: it can only be turned off")
		}
		m.mu.Lock()
		defer m.mu.Unlock()
		for _, f := range []string{"plugin.wasm", "plugin.json"} {
			if err := os.Remove(filepath.Join(m.pdir(id), f)); err != nil && !os.IsNotExist(err) {
				return err
			}
		}
		return nil
	}
	defer m.closeRetired() // after releasing mu
	m.mu.Lock()
	defer m.mu.Unlock()
	m.retireLocked(id)
	delete(m.runs, id)
	return os.RemoveAll(m.pdir(id))
}

// Input: what nd_tick receives.
type Input struct {
	Hook   string          `json:"hook"` // "tick"
	Time   string          `json:"time"` // local HH:MM
	Day    string          `json:"day"`  // Mon Tue Wed Thu Fri Sat Sun
	Date   string          `json:"date"` // YYYY-MM-DD
	Unix   int64           `json:"unix"`
	Config json.RawMessage `json:"config"`
	// only with the counters permission
	Counters *Counters `json:"counters,omitempty"`
	// only with the statistics permission
	Stats *Stats `json:"stats,omitempty"`
}

// TopN: ranking rows passed to the plugins.
const TopN = 20

// Stats: rankings since the service started.
type Stats struct {
	Queried []Entry `json:"queried"`
	Blocked []Entry `json:"blocked"`
}

// Entry: a domain and how many times it appears.
type Entry struct {
	Domain string `json:"domain"`
	Count  uint64 `json:"count"`
}

// Counters: totals since the service started.
type Counters struct {
	Queries uint64 `json:"queries"`
	Blocked uint64 `json:"blocked"`
}

// Output: the answer of nd_tick.
type Output struct {
	Block    []string `json:"block"`    // domains (block permission)
	Services []string `json:"services"` // service ids (block permission)
	Allow    []string `json:"allow"`    // domains (exceptions permission)
	Alerts   []Alert  `json:"alerts"`   // alerts permission
	Banner   string   `json:"banner"`   // banner permission: plain text, empty = none
	Log      string   `json:"log"`      // a line for the service log
}

// Alert: alert sent by a plugin.
type Alert struct {
	Title string `json:"title"`
	Text  string `json:"text"`
}

var days = []string{"sun", "mon", "tue", "wed", "thu", "fri", "sat"}

// Run runs the enabled plugins every minute until ctx ends.
func (m *Manager) Run(ctx context.Context) {
	for {
		m.Tick(ctx)
		now := m.Now()
		select {
		case <-ctx.Done():
			return
		case <-time.After(now.Truncate(time.Minute).Add(time.Minute + time.Second).Sub(now)):
		}
	}
}

// Tick: one round of all the enabled plugins; rewrites the lists for dnsdist.
// One round at a time (tickMu): so the alert limit, which starts from the
// previous round, holds even when the Plugins page starts one.
func (m *Manager) Tick(ctx context.Context) {
	m.tickMu.Lock()
	defer func() {
		// once the round is over nobody uses the modules any more: the ones removed
		// from m.mods in the meantime are closed (turned off, removed or updated)
		m.closeRetiredLocked()
		m.tickMu.Unlock()
		m.closeRetired() // removed between the closing and Unlock
	}()
	now := m.Now()
	block, allow := map[string]bool{}, map[string]bool{}
	var svc map[string][]string
	for _, p := range m.List() {
		if !p.Enabled {
			continue
		}
		in := Input{Hook: "tick", Time: now.Format("15:04"), Day: days[now.Weekday()],
			Date: now.Format("2006-01-02"), Unix: now.Unix(), Config: json.RawMessage(p.Config)}
		if p.Has(PermCounters) && m.Host.Totals != nil {
			all, bl := m.Host.Totals()
			in.Counters = &Counters{Queries: all, Blocked: bl}
		}
		if p.Has(PermStats) && m.Host.Top != nil {
			q, b := m.Host.Top(TopN)
			in.Stats = &Stats{Queried: nonNil(q), Blocked: nonNil(b)}
		}
		var out Output
		var err error
		if mod := officialModule(p.ID); mod != nil {
			out, err = m.callOfficial(ctx, mod, in)
		} else {
			out, err = m.call(ctx, p.ID, in)
		}
		if errors.Is(err, errOff) { // turned off or removed before the call
			m.mu.Lock()
			delete(m.runs, p.ID)
			m.mu.Unlock()
			continue
		}
		ri := &runInfo{at: now, name: p.Name}
		m.mu.Lock()
		if old := m.runs[p.ID]; old != nil {
			ri.alerts = append([]time.Time{}, old.alerts...)
		}
		m.mu.Unlock()
		m.apply(ctx, p, ri, out, err, block, allow, &svc)
		// turned off, updated or removed while running: no round (and no banner)
		m.mu.Lock()
		on := m.enabledLocked(p.ID)
		if on {
			m.runs[p.ID] = ri
		} else {
			delete(m.runs, p.ID)
		}
		m.mu.Unlock()
		if !on {
			stopOfficial(p.ID) // turned off while running: no data left
		}
	}
	if err := m.writeLists(block, allow); err != nil {
		log.Printf("plugin: writing lists: %v", err)
	}
}

// enabledLocked: the plugin is installed and enabled now (state.json).
// It must be called with m.mu held: Enable, Disable, Install and Remove change
// state.json (or the folder) under m.mu.
func (m *Manager) enabledLocked(id string) bool {
	b, err := os.ReadFile(filepath.Join(m.pdir(id), "state.json"))
	if err != nil {
		return false
	}
	var st State
	return json.Unmarshal(b, &st) == nil && st.Enabled
}

// apply: the answer of a plugin, filtered by the granted permissions.
func (m *Manager) apply(ctx context.Context, p Plugin, ri *runInfo, out Output, err error,
	block, allow map[string]bool, svc *map[string][]string) {
	{
		if err != nil {
			ri.err = err.Error()
			log.Printf("plugin %s: %v", p.ID, err)
			return
		}
		if out.Log != "" {
			log.Printf("plugin %s: %.200s", p.ID, out.Log)
		}
		if p.Has(PermBlock) {
			if len(out.Services) > 0 && *svc == nil && m.Host.Services != nil {
				*svc = m.Host.Services()
			}
			n := 0
			add := func(d string) {
				if n >= MaxDomains {
					return
				}
				if d, ok := m.norm(d); ok {
					block[d] = true
					n++
				}
			}
			for _, d := range out.Block {
				add(d)
			}
			for _, id := range out.Services {
				for _, d := range (*svc)[id] {
					add(d)
				}
			}
			ri.blocks = n
		}
		if p.Has(PermAllow) {
			for i, d := range out.Allow {
				if i >= MaxDomains {
					break
				}
				if d, ok := m.norm(d); ok {
					allow[d] = true
					ri.allows++
				}
			}
		}
		if p.Has(PermAlerts) {
			for _, a := range out.Alerts {
				m.alert(ctx, p, ri, a)
			}
		}
		if p.Has(PermBanner) {
			ri.banner = CleanBanner(out.Banner)
		}
	}
}

// CleanBanner: a line of plain text, at most MaxBanner characters
// (HTML is guarded by the page template, which shows it as text).
func CleanBanner(s string) string {
	s = strings.Join(strings.FieldsFunc(s, func(r rune) bool {
		return unicode.IsSpace(r) || unicode.IsControl(r) || r == '\u200b' || r == '\u202e' || r == '\u202d'
	}), " ")
	if r := []rune(s); len(r) > MaxBanner {
		s = strings.TrimSpace(string(r[:MaxBanner-1])) + "…"
	}
	return s
}

// Banner: message of an enabled plugin with the banner permission.
type Banner struct {
	Plugin string // plugin name
	Text   string
}

// Banners: the messages to show now, in plugin name order.
// A plugin turned off or removed has none (Disable and Remove clear the round).
func (m *Manager) Banners() []Banner {
	if m == nil {
		return nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []Banner
	for _, r := range m.runs {
		if r.banner != "" {
			out = append(out, Banner{Plugin: r.name, Text: r.banner})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Plugin < out[j].Plugin })
	return out
}

func (m *Manager) norm(d string) (string, bool) {
	if m.Host.Normal != nil {
		return m.Host.Normal(d)
	}
	d = strings.ToLower(strings.Trim(strings.TrimSpace(d), "."))
	return d, d != "" && !strings.ContainsAny(d, " /")
}

func (m *Manager) alert(ctx context.Context, p Plugin, ri *runInfo, a Alert) {
	now := m.Now()
	var recent []time.Time
	for _, t := range ri.alerts {
		if now.Sub(t) < time.Hour {
			recent = append(recent, t)
		}
	}
	ri.alerts = recent
	if len(recent) >= MaxAlerts || m.Host.Alert == nil {
		return
	}
	ri.alerts = append(ri.alerts, now)
	title := fmt.Sprintf("%.80s", "Plugin "+p.Name+": "+a.Title)
	text := fmt.Sprintf("%.1000s", a.Text)
	if err := m.Host.Alert(ctx, title, text); err != nil {
		log.Printf("plugin %s: alert not sent: %v", p.ID, err)
	}
}

// writeLists writes plugin_block.cdb and plugin_allow.cdb, only if they change.
func (m *Manager) writeLists(block, allow map[string]bool) error {
	for i, set := range []map[string]bool{block, allow} {
		keys := make([]string, 0, len(set))
		for d := range set {
			keys = append(keys, d)
		}
		sort.Strings(keys)
		sig := strings.Join(keys, "\n")
		name := []string{"plugin_block.cdb", "plugin_allow.cdb"}[i]
		path := filepath.Join(m.OutDir, name)
		m.mu.Lock()
		same := m.lastOut[i] == sig
		m.mu.Unlock()
		if _, err := os.Stat(path); same && err == nil {
			continue
		}
		if err := cdb.WriteFile(path, keys, []byte("1")); err != nil {
			return err
		}
		m.mu.Lock()
		m.lastOut[i] = sig
		m.mu.Unlock()
	}
	return nil
}

// cached: the already compiled module of id, if any.
func (m *Manager) cached(id string) wazero.CompiledModule {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.mods[id]
}

// compile compiles wasm within CompileTimeout. With the context expired (before
// or during) it returns an error and keeps nothing.
func (m *Manager) compile(parent context.Context, wasm []byte) (wazero.CompiledModule, error) {
	ctx, cancel := context.WithTimeout(parent, CompileTimeout)
	defer cancel()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	cm, err := m.compileFn(ctx, wasm)
	if err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		cm.Close(context.Background())
		return nil, err
	}
	return cm, nil
}

// module: the compiled module of the plugin; the first time it compiles it, without
// holding m.mu (Get, List and Banners answer meanwhile). A plugin turned off or
// removed is not compiled and does not enter m.mods (errOff).
func (m *Manager) module(ctx context.Context, id string) (wazero.CompiledModule, error) {
	if cm := m.cached(id); cm != nil {
		return cm, nil
	}
	m.compMu.Lock()
	defer m.compMu.Unlock()
	if cm := m.cached(id); cm != nil { // compiled while we were waiting
		return cm, nil
	}
	m.mu.Lock()
	on := m.enabledLocked(id)
	m.mu.Unlock()
	if !on {
		return nil, errOff
	}
	wasm, err := os.ReadFile(filepath.Join(m.pdir(id), "plugin.wasm"))
	if err != nil {
		return nil, err
	}
	cm, err := m.compile(ctx, wasm)
	if err != nil {
		return nil, fmt.Errorf("compilation: %w", err)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.enabledLocked(id) {
		// turned off or removed while we were compiling: nobody knows cm
		cm.Close(context.Background())
		return nil, errOff
	}
	if old := m.mods[id]; old != nil {
		cm.Close(context.Background())
		return old, nil
	}
	m.mods[id] = cm
	return cm, nil
}

// call: calls the plugin on its instance (creating it at the first round or after
// an error), without files, network or environment; stdout and stderr are lost.
// It must be called with tickMu held (from Tick).
func (m *Manager) call(parent context.Context, id string, in Input) (Output, error) {
	var out Output
	cm, err := m.module(parent, id) // the first time it compiles: it may take a few seconds
	if err != nil {
		return out, err
	}
	// cm stays valid until the end of the round: Disable, Remove and Install
	// remove it from m.mods but only whoever holds tickMu closes it (closeRetired)
	if m.beforeInstantiate != nil {
		m.beforeInstantiate(id, cm)
	}
	// with WithCloseOnContextDone, on timeout wazero closes the instance
	ctx, cancel := context.WithTimeout(parent, m.callTimeout)
	defer cancel()
	it := m.insts[id]
	if it != nil && it.cm != cm { // instance of an old version
		m.dropInstance(id)
		it = nil
	}
	if it == nil {
		// real clocks (runtimes like the Go one use them to sleep),
		// no files, network or environment variables
		mod, err := m.rt.InstantiateModule(ctx, cm, wazero.NewModuleConfig().
			WithName("").WithStartFunctions("_initialize").
			WithSysWalltime().WithSysNanotime().WithSysNanosleep())
		if err != nil {
			if ctx.Err() != nil {
				return out, fmt.Errorf("start too slow (more than %s)", m.callTimeout)
			}
			return out, fmt.Errorf("start: %w", err)
		}
		it = &instance{cm: cm, mod: mod}
		m.insts[id] = it
	}
	out, err = m.invoke(ctx, it.mod, in)
	if err != nil {
		// after an error the plugin state is not reliable: start again
		m.dropInstance(id)
	}
	return out, err
}

// invoke: nd_alloc, input, nd_tick, output.
func (m *Manager) invoke(ctx context.Context, mod api.Module, in Input) (Output, error) {
	var out Output
	inB, _ := json.Marshal(in)
	res, err := mod.ExportedFunction("nd_alloc").Call(ctx, uint64(len(inB)))
	if err != nil {
		return out, fmt.Errorf("nd_alloc: %w", err)
	}
	ptr := uint32(res[0])
	if !mod.Memory().Write(ptr, inB) {
		return out, errors.New("nd_alloc: address outside memory")
	}
	res, err = mod.ExportedFunction("nd_tick").Call(ctx, uint64(ptr), uint64(len(inB)))
	if err != nil {
		if ctx.Err() != nil {
			return out, fmt.Errorf("too slow (more than %s)", m.callTimeout)
		}
		return out, fmt.Errorf("nd_tick: %w", err)
	}
	optr, olen := uint32(res[0]>>32), uint32(res[0])
	if olen == 0 {
		return out, nil
	}
	if olen > MaxOutput {
		return out, errors.New("answer too large")
	}
	b, ok := mod.Memory().Read(optr, olen)
	if !ok {
		return out, errors.New("answer outside memory")
	}
	if err := json.Unmarshal(b, &out); err != nil {
		return out, fmt.Errorf("answer is not JSON: %w", err)
	}
	return out, nil
}

func nonNil(e []Entry) []Entry {
	if e == nil {
		return []Entry{}
	}
	return e
}
