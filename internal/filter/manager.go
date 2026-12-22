// Package filter manages blocklists, blockable services and exceptions:
// it downloads the lists, merges them and writes the CDB files read by dnsdist.
package filter

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"runtime/debug"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"nodusdns/internal/cdb"
	"nodusdns/internal/store"
)

const (
	ModeZero     = "zero"     // answers 0.0.0.0 / ::
	ModeNXDomain = "nxdomain" // answers "non-existent domain"
	ModePage     = "page"     // answers with the nodusDNS IP, which shows the block page
	maxListSize  = 200 << 20
)

type Manager struct {
	st       *store.Store
	dir      string // data_dir
	interval time.Duration
	client   *http.Client

	mu       sync.RWMutex
	index    domainIndex         // domains of the active lists (fingerprints)
	bitName  []string            // bit -> list name
	svcIdx   map[string][]string // domain -> services
	custom   map[string]bool     // personal blocks
	allow    map[string]bool     // exceptions
	lallow   map[string]string   // exceptions of the lists -> list
	patterns []pattern           // wildcards and regexes
	services []Service           // service catalogue
	status   Status

	PageAddr string // nodusDNS address for the devices (dns_addr)

	RunDir     string // in-memory folder of the app (/run/nodusdns); "" = none
	DnsdistRun string // the one of dnsdist, with the list of the blocked
	// CrowdSecOn: is the CrowdSec connection on (Settings ›
	// Security)? It decides who does the second level of the DNS blocks. nil = no.
	CrowdSecOn func() bool
	freeMu     sync.Mutex

	// NetsChanged: a DDNS name changed address (rewrites devices.txt)
	NetsChanged func() error

	// Resolve resolves a name with the Recursor (for safe search)
	Resolve  func(ctx context.Context, name string) ([]string, error)
	safeMu   sync.Mutex
	safeIPs  map[string][]string
	safeAt   map[string]time.Time
	safeLast time.Time
	safeMiss bool // a target without addresses: tried again at the next check

	buildMu sync.Mutex    // only one update at a time
	kick    chan struct{} // rebuild requests (grouped)
}

type Status struct {
	Running    bool
	LastBuild  time.Time
	LastUpdate time.Time
	BlockKeys  int
	AllowKeys  int
	LastError  string
	LowMemory  bool // some list skipped for lack of memory: retry by itself
}

func New(st *store.Store, dataDir string, interval time.Duration) (*Manager, error) {
	if err := os.MkdirAll(filepath.Join(dataDir, "lists"), 0o755); err != nil {
		return nil, err
	}
	m := &Manager{
		st:       st,
		dir:      dataDir,
		interval: interval,
		client:   &http.Client{Timeout: 2 * time.Minute},
		kick:     make(chan struct{}, 1),
	}
	// new compared to earlier versions: dnsdist wants to find them
	for _, f := range []string{"hard.cdb", "list_allow.cdb"} {
		if p := filepath.Join(dataDir, f); !exists(p) {
			if err := cdb.WriteFile(p, nil, []byte("1")); err != nil {
				return nil, err
			}
		}
	}
	go m.rebuildWorker()
	if t, err := time.Parse(time.RFC3339, st.Setting("last_update", "")); err == nil {
		m.status.LastUpdate = t
	}
	return m, nil
}

// SetTransport: where the lists are downloaded from (outgoing proxy).
func (m *Manager) SetTransport(t http.RoundTripper) { m.client.Transport = t }

func (m *Manager) Mode() string { return m.st.Setting("block_mode", ModeZero) }

func (m *Manager) SetMode(mode string) error {
	switch mode {
	case ModeZero, ModeNXDomain:
	case ModePage:
		if v4, v6 := m.PageIPs(); v4 == "" && v6 == "" {
			return errors.New("the nodusDNS address is unknown: enter it in «Page address»")
		}
	default:
		return fmt.Errorf("unknown mode %q", mode)
	}
	if err := m.st.SetSetting("block_mode", mode); err != nil {
		return err
	}
	return m.writeMode()
}

func (m *Manager) AntiBypass() bool { return m.st.Setting("antibypass", "0") == "1" }

// SetAntiBypass turns the anti-bypass list and the canary domains on or off.
func (m *Manager) SetAntiBypass(on bool) error {
	v := "0"
	if on {
		v = "1"
	}
	if err := m.st.SetSetting("antibypass", v); err != nil {
		return err
	}
	if err := m.st.SetSourceEnabledByURL(AntiBypassURL, on); err != nil {
		return err
	}
	m.RebuildAsync()
	return nil
}

// Protections on the answers (applied by dnsdist).
const (
	OptCNAME  = "cname"  // blocks the trackers hidden behind an alias
	OptRebind = "rebind" // DNS rebinding protection
)

// RebindDefaults: well-known services that answer with home IPs on purpose.
// No nip.io, sslip.io and the like: anyone can write the IP they want in them.
// Whoever uses them adds them to the list in the panel.
var RebindDefaults = []string{"plex.direct", "localhost", "home.arpa", "local", "lan", "internal", "fritz.box"}

func (m *Manager) Option(k string) bool { return m.st.Setting("opt_"+k, "1") == "1" }

func (m *Manager) SetOption(k string, on bool) error {
	if k != OptCNAME && k != OptRebind {
		return fmt.Errorf("unknown option %q", k)
	}
	v := "0"
	if on {
		v = "1"
	}
	if err := m.st.SetSetting("opt_"+k, v); err != nil {
		return err
	}
	return m.writeMode()
}

// RebindOK: user domains that may answer with home IPs.
func (m *Manager) RebindOK() []string {
	return strings.Fields(m.st.Setting("rebind_ok", ""))
}

// SetRebindOK validates and saves the list; returns the rejected names.
func (m *Manager) SetRebindOK(text string) ([]string, error) {
	var ok, bad []string
	seen := map[string]bool{}
	for _, f := range strings.FieldsFunc(text, func(c rune) bool { return c == ' ' || c == ',' || c == '\n' || c == '\r' || c == '\t' }) {
		d, good := NormDomain(f)
		if !good {
			// single-label names allowed too (e.g. "home")
			d = strings.ToLower(strings.Trim(f, "."))
			if _, g := NormDomain(d + ".x"); !g || strings.Contains(d, ".") {
				bad = append(bad, f)
				continue
			}
		}
		if !seen[d] {
			seen[d] = true
			ok = append(ok, d)
		}
	}
	sort.Strings(ok)
	if err := m.st.SetSetting("rebind_ok", strings.Join(ok, " ")); err != nil {
		return bad, err
	}
	return bad, m.writeMode()
}

// writeMode writes the options read by dnsdist (block_mode) and the exceptions
// of the anti-rebinding (rebind_ok.cdb).
func (m *Manager) writeMode() error {
	if err := m.writeACL(); err != nil {
		return err
	}
	keys := append(append([]string{}, RebindDefaults...), m.RebindOK()...)
	sort.Strings(keys)
	keys = slices.Compact(keys)
	if err := cdb.WriteFile(filepath.Join(m.dir, "rebind_ok.cdb"), keys, []byte("1")); err != nil {
		return fmt.Errorf("writing rebind_ok.cdb: %w", err)
	}
	b := func(k string) string {
		if m.Option(k) {
			return "1"
		}
		return "0"
	}
	txt := m.Mode() + "\n" + OptCNAME + "=" + b(OptCNAME) + "\n" + OptRebind + "=" + b(OptRebind) + "\n"
	if m.Mode() == ModePage {
		v4, v6 := m.PageIPs()
		if v4 != "" {
			txt += "ip4=" + v4 + "\n"
		}
		if v6 != "" {
			txt += "ip6=" + v6 + "\n"
		}
	}
	if t := m.PausedUntil(); !t.IsZero() {
		txt += fmt.Sprintf("pause=%d\n", t.Unix())
	}
	return writeAtomic(filepath.Join(m.dir, "block_mode"), []byte(txt))
}

func (m *Manager) Status() Status {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.status
}

func (m *Manager) Services() []Service {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.services
}

// Run: at first start it builds from the cached files (downloading the
// missing ones), then updates everything every "interval".
func (m *Manager) Run(ctx context.Context) {
	if err := m.Rebuild(false); err != nil {
		log.Printf("filters: %v", err)
	}
	if err := m.WriteSafe(); err != nil {
		log.Printf("safe search: %v", err)
	}
	t := time.NewTicker(10 * time.Minute)
	defer t.Stop()
	for {
		if m.safeDue() {
			if err := m.WriteSafe(); err != nil {
				log.Printf("safe search: %v", err)
			}
		}
		if every := m.Interval(); every > 0 && time.Since(m.Status().LastUpdate) >= every {
			if err := m.Update(); err != nil {
				log.Printf("filters: update: %v", err)
			}
		} else if st := m.Status(); st.LowMemory && time.Since(st.LastBuild) >= 9*time.Minute {
			if err := m.Rebuild(false); err != nil {
				log.Printf("filters: %v", err)
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// Update downloads again all the active lists and the service registry.
func (m *Manager) Update() error {
	err := m.Rebuild(true)
	now := time.Now().UTC()
	m.st.SetSetting("last_update", now.Format(time.RFC3339))
	m.mu.Lock()
	m.status.LastUpdate = now
	m.mu.Unlock()
	return err
}

// UpdateAsync starts Update in the background (for the page buttons).
func (m *Manager) UpdateAsync() {
	go func() {
		if err := m.Update(); err != nil {
			log.Printf("filters: %v", err)
		}
	}()
}

// RebuildAsync asks for a rebuild. Several close requests
// (e.g. several saves in a row) become a single one.
func (m *Manager) RebuildAsync() {
	m.mu.Lock()
	m.status.Running = true
	m.mu.Unlock()
	select {
	case m.kick <- struct{}{}:
	default:
	}
}

func (m *Manager) rebuildWorker() {
	for range m.kick {
		time.Sleep(time.Second)
		if err := m.Rebuild(false); err != nil {
			log.Printf("filters: %v", err)
		}
	}
}

func (m *Manager) listPath(id int64) string {
	return filepath.Join(m.dir, "lists", fmt.Sprintf("%d.txt", id))
}

// dropOrphans removes the cached files of deleted lists.
func (m *Manager) dropOrphans(sources []store.Source) {
	keep := map[string]bool{}
	for _, s := range sources {
		keep[m.listPath(s.ID)] = true
	}
	files, _ := filepath.Glob(filepath.Join(m.dir, "lists", "*.txt"))
	for _, f := range files {
		if !keep[f] {
			os.Remove(f)
		}
	}
}

// Rebuild rebuilds the CDB files. With download=true it downloads the lists again,
// otherwise it downloads only the ones missing from the cache.
func (m *Manager) Rebuild(download bool) error {
	m.buildMu.Lock()
	defer m.buildMu.Unlock()
	m.setRunning(true)
	defer m.setRunning(false)
	start := time.Now()
	var errs []string

	// services
	svcPath := filepath.Join(m.dir, "services.json")
	if download || !exists(svcPath) {
		if err := m.fetch(ServicesURL, svcPath); err != nil {
			errs = append(errs, "services: "+err.Error())
		}
	}
	var services []Service
	if b, err := os.ReadFile(svcPath); err == nil {
		if services, err = ParseServices(b); err != nil {
			errs = append(errs, "services: "+err.Error())
		}
	}

	// active lists
	sources, err := m.st.Sources()
	if err != nil {
		return err
	}
	m.dropOrphans(sources)
	ruleBlock, ruleAllow, rulePats, _ := userRules(m.Rules())
	b := builder{limit: m.DomainLimit(), pats: rulePats}
	var bitName []string
	var loaded []listFile // loaded lists, in bit order
	lowMemory := false
	for _, src := range sources {
		if !src.Enabled {
			continue
		}
		if len(bitName) >= 64 {
			errs = append(errs, "at most 64 active lists")
			break
		}
		p := m.listPath(src.ID)
		var fetchErr string
		downloaded := false
		if download || !exists(p) {
			if err := m.fetch(src.URL, p); err != nil {
				fetchErr = err.Error()
				errs = append(errs, src.Name+": "+fetchErr)
			} else {
				downloaded = true
			}
		}
		f, err := os.Open(p)
		if err != nil {
			m.st.SetSourceResult(src.ID, 0, 0, nonEmpty(fetchErr, err.Error()), false)
			continue
		}
		l := listFile{src.Name, p, src.Format}
		n, skipped, err := b.add(f, l)
		f.Close()
		switch {
		case errors.Is(err, ErrLimit), errors.Is(err, ErrMemory):
			// the whole list stays out, the others work
			lowMemory = lowMemory || errors.Is(err, ErrMemory)
			errs = append(errs, src.Name+": "+err.Error())
			m.st.SetSourceResult(src.ID, 0, 0, err.Error(), downloaded)
			continue
		case err != nil:
			fetchErr = nonEmpty(fetchErr, err.Error())
		}
		bitName = append(bitName, src.Name)
		loaded = append(loaded, l)
		m.st.SetSourceResult(src.ID, n, skipped, fetchErr, downloaded)
	}

	// active services
	enabledSvc, err := m.st.EnabledServices()
	if err != nil {
		return err
	}
	svcIdx := map[string][]string{}
	for _, s := range services {
		if !enabledSvc[s.ID] {
			continue
		}
		for _, d := range s.Domains {
			svcIdx[d] = append(svcIdx[d], s.Name)
		}
	}

	// personal
	custom := map[string]bool{}
	cb, _ := m.st.Custom("block")
	for _, d := range append(cb, ruleBlock...) {
		custom[d] = true
	}
	allow := map[string]bool{}
	ca, _ := m.st.Custom("allow")
	for _, d := range append(ca, ruleAllow...) {
		allow[d] = true
	}

	// domains of services and personal blocks
	extra := make(map[string]bool, len(svcIdx)+len(custom))
	for d := range svcIdx {
		extra[d] = true
	}
	for d := range custom {
		extra[d] = true
	}
	index, blockKeys, err := b.write(filepath.Join(m.dir, "block.cdb"), loaded, extra)
	if err != nil {
		return fmt.Errorf("writing block.cdb: %w", err)
	}
	allowKeys := sortedKeys(allow)
	for f, keys := range map[string][]string{
		"allow.cdb":      allowKeys,
		"hard.cdb":       sortedKeys(extra),
		"list_allow.cdb": sortedKeys(b.allow),
	} {
		if err := cdb.WriteFile(filepath.Join(m.dir, f), keys, []byte("1")); err != nil {
			return fmt.Errorf("writing %s: %w", f, err)
		}
	}
	if err := writeAtomic(filepath.Join(m.dir, "regex.txt"), regexFile(b.pats)); err != nil {
		return fmt.Errorf("writing regex.txt: %w", err)
	}
	var nx []string
	if m.AntiBypass() {
		nx = append(nx, Canaries...)
	}
	if err := cdb.WriteFile(filepath.Join(m.dir, "nx.cdb"), nx, []byte("1")); err != nil {
		return fmt.Errorf("writing nx.cdb: %w", err)
	}
	if err := m.writeMode(); err != nil {
		return err
	}

	m.mu.Lock()
	m.index, m.bitName, m.svcIdx, m.custom, m.allow, m.services = index, bitName, svcIdx, custom, allow, services
	m.lallow, m.patterns = b.allow, b.pats
	m.status.LastBuild = time.Now()
	m.status.BlockKeys = blockKeys
	m.status.LowMemory = lowMemory
	m.status.AllowKeys = len(allowKeys)
	m.status.LastError = strings.Join(errs, "; ")
	m.mu.Unlock()
	debug.FreeOSMemory() // the compilation memory goes back to the system at once
	log.Printf("filters: %d blocked domains, %d exceptions, %d lists, %d active services (%s)",
		blockKeys, len(allowKeys), len(bitName), len(enabledSvc), time.Since(start).Round(time.Millisecond))
	if len(errs) > 0 {
		return errors.New(m.status.LastError)
	}
	return nil
}

func (m *Manager) setRunning(on bool) {
	m.mu.Lock()
	m.status.Running = on
	m.mu.Unlock()
}

func (m *Manager) fetch(url, dst string) error {
	req, err := http.NewRequest(http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", "nodusDNS")
	resp, err := m.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	// to disk in pieces: a large list never passes all through memory
	return writeAtomicFrom(dst, func(w io.Writer) error {
		n, err := io.Copy(w, io.LimitReader(resp.Body, maxListSize+1))
		if err == nil && n > maxListSize {
			err = errors.New("file too large")
		}
		return err
	})
}

// CheckResult: why a domain is blocked or allowed.
type CheckResult struct {
	Domain  string
	Valid   bool
	Blocked bool
	AllowBy string   // exception that allows it
	Reasons []string // lists / services / personal blocks

	// the same reasons, split, for the block page
	Lists, Services []string
	Custom          bool
}

func (m *Manager) Check(q string) CheckResult {
	d, ok := NormDomain(q)
	r := CheckResult{Domain: d, Valid: ok}
	if !ok {
		r.Domain = q
		return r
	}
	canary := false
	if m.AntiBypass() {
		for _, c := range Canaries {
			if d == c || strings.HasSuffix(d, "."+c) {
				canary = true
			}
		}
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	seen := map[string]bool{}
	hard := canary // blocked by hand: the exceptions of the lists do not apply
	listAllow := ""
	if canary {
		add(&r.Reasons, seen, "anti-bypass: canary domain, NXDOMAIN answer")
	}
	for s := d; strings.Contains(s, "."); s = s[strings.IndexByte(s, '.')+1:] {
		if r.AllowBy == "" && m.allow[s] {
			r.AllowBy = s
		}
		if l := m.lallow[s]; l != "" && listAllow == "" {
			listAllow = fmt.Sprintf("%s (list %s)", s, l)
		}
		if bits := m.index.lists(s); bits != 0 {
			for i, name := range m.bitName {
				if bits&(1<<i) != 0 {
					add(&r.Reasons, seen, fmt.Sprintf("list %s (%s)", name, s))
					add(&r.Lists, seen, name)
				}
			}
		}
		for _, svc := range m.svcIdx[s] {
			hard = true
			add(&r.Reasons, seen, fmt.Sprintf("service %s (%s)", svc, s))
			add(&r.Services, seen, svc)
		}
		if m.custom[s] {
			hard, r.Custom = true, true
			add(&r.Reasons, seen, fmt.Sprintf("personal block (%s)", s))
		}
	}
	for _, p := range m.matching(d) {
		switch {
		case p.allow && p.user:
			r.AllowBy = nonEmpty(r.AllowBy, p.expr)
		case p.allow:
			listAllow = nonEmpty(listAllow, fmt.Sprintf("%s (list %s)", p.expr, p.list))
		case p.user:
			hard, r.Custom = true, true
			add(&r.Reasons, seen, fmt.Sprintf("personal rule (%s)", p.expr))
		default:
			add(&r.Reasons, seen, fmt.Sprintf("list %s (%s)", p.list, p.expr))
			add(&r.Lists, seen, p.list)
		}
	}
	if r.AllowBy == "" && !hard {
		r.AllowBy = listAllow
	}
	r.Blocked = len(r.Reasons) > 0 && r.AllowBy == ""
	return r
}

func add(list *[]string, seen map[string]bool, s string) {
	if !seen[s] {
		seen[s] = true
		*list = append(*list, s)
	}
}

func exists(p string) bool { _, err := os.Stat(p); return err == nil }

func nonEmpty(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

func writeAtomic(path string, b []byte) error {
	return writeAtomicFrom(path, func(w io.Writer) error { _, err := w.Write(b); return err })
}

func writeAtomicFrom(path string, fill func(io.Writer) error) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".tmp-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if err := fill(tmp); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Chmod(0o644); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}
