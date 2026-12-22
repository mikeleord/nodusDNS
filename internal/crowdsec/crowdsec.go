// Package crowdsec: list of malicious addresses taken from a CrowdSec already
// installed (optional, off at first). nodusDNS asks for the decisions
// from its local API, as the other programs connected to CrowdSec do, and
// passes the addresses to dnsdist, which does not answer whoever is listed.
//
// The list lives only in memory (/run/nodusdns). nodusDNS sends nothing to
// CrowdSec. Optionally, a second credential ("machine": name and password)
// is used only by the Unblock button, to remove a ban from the panel.
package crowdsec

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"nodusdns/internal/store"
)

const (
	DefaultURL = "http://127.0.0.1:8080"
	Every      = time.Minute
	maxEntries = 200000
	maxBody    = 64 << 20
	indexFile  = "crowdsec.idx" // name of the list in use, read by nodusdns.lua
	listPrefix = "crowdsec-"
)

// Errors shown in the panel.
var (
	ErrURL     = errors.New("invalid address: it is usually http://127.0.0.1:8080")
	ErrKey     = errors.New("the CrowdSec key is missing")
	ErrNewKey  = errors.New("if you change the address, enter the key again")
	ErrRefused = errors.New("CrowdSec rejects the key")
	ErrDown    = errors.New("CrowdSec does not answer at this address")
	ErrAnswer  = errors.New("invalid answer: this does not look like CrowdSec")
	ErrRun     = errors.New("the /run/nodusdns folder is missing")

	ErrMachine        = errors.New("enter the machine name (letters, digits, . _ -) and the password")
	ErrMachineRefused = errors.New("CrowdSec rejects the machine name or password")
	ErrNoMachine      = errors.New("unblocking needs the CrowdSec machine credential")
	ErrUnbanIP        = errors.New("invalid address")
)

// Origins of the bans decided on this server (from logs, by hand or from the WAF): they are
// the ones to show. The others (community, blocklist) are tens of
// thousands and are only counted.
var localOrigins = []string{"crowdsec", "cscli", "appsec", "console"}

const maxShown = 200 // bans shown in the panel

type decision struct {
	ID       int64  `json:"id"`
	Scope    string `json:"scope"`
	Type     string `json:"type"`
	Value    string `json:"value"`
	Duration string `json:"duration"`
	Origin   string `json:"origin"`
	Scenario string `json:"scenario"`
}

type entry struct {
	net   netip.Prefix
	till  time.Time
	local bool   // decided on this server
	why   string // scenario, only for local ones
}

// Ban: a ban decided on this server, for "Blocked now".
type Ban struct {
	Net      string
	Scenario string
	Until    time.Time
}

// Name: the address to show.
func (b Ban) Name() string {
	return strings.TrimSuffix(strings.TrimSuffix(b.Net, "/32"), "/128")
}

// Left: minutes left (at least 1).
func (b Ban) Left() int { return max(1, int(time.Until(b.Until).Minutes()+0.5)) }

type Status struct {
	On      bool
	URL     string
	Key     bool   // a key is saved
	Machine string // machine name for Unblock, "" = none
	Count   int
	At      time.Time // last successful update
	Err     string
	// Firewall: the firewall bouncer on this server. 0 = unknown (CrowdSec
	// on another machine, or systemctl does not answer), 1 = active, 2 = no.
	Firewall int
	Bans     []Ban // bans decided on this server, at most maxShown
	BansMore int   // the extra ones, not shown
}

type Manager struct {
	St     *store.Store
	RunDir string
	HTTP   *http.Client

	// IsActive tells whether a systemd service is active (replaceable in tests).
	IsActive func(ctx context.Context, unit string) (active, known bool)

	run     sync.Mutex // one update at a time
	mu      sync.Mutex
	entries map[int64]entry
	started bool // the full list is there: the news is enough
	written string
	status  Status
	fw      int
	fwAt    time.Time
}

func New(st *store.Store, runDir string) *Manager {
	return &Manager{St: st, RunDir: runDir, entries: map[int64]entry{}, IsActive: isActive,
		HTTP: &http.Client{Timeout: 30 * time.Second,
			Transport: &http.Transport{Proxy: nil},
			// the key must not end up elsewhere
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}
}

func (m *Manager) On() bool { return m.St.Setting("crowdsec", "0") == "1" }

func (m *Manager) url() string { return m.St.Setting("crowdsec_url", DefaultURL) }
func (m *Manager) key() string { return m.St.Setting("crowdsec_key", "") }

func (m *Manager) machine() (string, string) {
	return m.St.Setting("crowdsec_machine", ""), m.St.Setting("crowdsec_machine_pass", "")
}

func (m *Manager) Status() Status {
	m.mu.Lock()
	s := m.status
	s.Bans = nil
	for _, e := range m.entries {
		if e.local {
			s.Bans = append(s.Bans, Ban{Net: e.net.String(), Scenario: e.why, Until: e.till})
		}
	}
	m.mu.Unlock()
	// several bans on the same network: the longest-lasting counts
	slices.SortFunc(s.Bans, func(a, b Ban) int {
		if c := strings.Compare(a.Net, b.Net); c != 0 {
			return c
		}
		return b.Until.Compare(a.Until)
	})
	s.Bans = slices.CompactFunc(s.Bans, func(a, b Ban) bool { return a.Net == b.Net })
	slices.SortFunc(s.Bans, func(a, b Ban) int { return b.Until.Compare(a.Until) })
	if len(s.Bans) > maxShown {
		s.BansMore, s.Bans = len(s.Bans)-maxShown, s.Bans[:maxShown]
	}
	s.On, s.URL, s.Key = m.On(), m.url(), m.key() != ""
	s.Machine, _ = m.machine()
	s.Firewall = m.firewall()
	return s
}

// LocalNets: all the networks banned on this server, the smallest first. From
// memory, without asking CrowdSec.
func (m *Manager) LocalNets() []netip.Prefix {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []netip.Prefix
	for _, e := range m.entries {
		if e.local {
			out = append(out, e.net)
		}
	}
	slices.SortFunc(out, func(a, b netip.Prefix) int {
		if c := b.Bits() - a.Bits(); c != 0 {
			return c
		}
		return a.Addr().Compare(b.Addr())
	})
	return slices.Compact(out)
}

// firewall: is there the firewall bouncer? Without it, the bans apply only to DNS.
// Checked only if CrowdSec is on this machine, at most every 5 minutes.
func (m *Manager) firewall() int {
	if !m.On() || m.IsActive == nil {
		return 0
	}
	u, err := url.Parse(m.url())
	if err != nil {
		return 0
	}
	if a, err := netip.ParseAddr(u.Hostname()); u.Hostname() != "localhost" && (err != nil || !a.IsLoopback()) {
		return 0
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if time.Since(m.fwAt) < 5*time.Minute {
		return m.fw
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	active, known := m.IsActive(ctx, "crowdsec-firewall-bouncer.service")
	m.fw, m.fwAt = 0, time.Now()
	switch {
	case active:
		m.fw = 1
	case known:
		m.fw = 2
	}
	return m.fw
}

// isActive: "systemctl is-active". If systemctl is missing or does not answer, it is
// unknown.
func isActive(ctx context.Context, unit string) (bool, bool) {
	out, err := exec.CommandContext(ctx, "systemctl", "is-active", unit).Output()
	state := strings.TrimSpace(string(out))
	if err == nil {
		return state == "active", true
	}
	var ee *exec.ExitError
	if errors.As(err, &ee) && state != "" && ctx.Err() == nil {
		return false, true // inactive, failed, unit that does not exist
	}
	return false, false
}

// SetOn turns on and off. When off the list is emptied at once.
func (m *Manager) SetOn(ctx context.Context, on bool) error {
	v := "0"
	if on {
		v = "1"
	}
	if err := m.St.SetSetting("crowdsec", v); err != nil {
		return err
	}
	if on && m.key() == "" {
		return nil // the key is written right after
	}
	return m.Refresh(ctx, true)
}

// Save tries address and key and, if they work, saves them. Empty key =
// the previous one.
func (m *Manager) Save(ctx context.Context, addr, key string) error {
	addr = strings.TrimRight(strings.TrimSpace(addr), "/")
	u, err := url.Parse(addr)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return ErrURL
	}
	if key = strings.TrimSpace(key); key == "" {
		if key = m.key(); key == "" {
			return ErrKey
		}
		if addr != m.url() {
			return ErrNewKey
		}
	}
	if _, err := m.fetch(ctx, addr, key, true); err != nil {
		return err
	}
	for k, v := range map[string]string{"crowdsec_url": addr, "crowdsec_key": key} {
		if err := m.St.SetSetting(k, v); err != nil {
			return err
		}
	}
	return m.Refresh(ctx, true)
}

type stream struct {
	New     []decision `json:"new"`
	Deleted []decision `json:"deleted"`
}

func (m *Manager) fetch(ctx context.Context, addr, key string, startup bool) (s stream, err error) {
	r, err := http.NewRequestWithContext(ctx, "GET", fmt.Sprintf("%s/v1/decisions/stream?startup=%t", addr, startup), nil)
	if err != nil {
		return s, ErrURL
	}
	r.Header.Set("X-Api-Key", key)
	r.Header.Set("User-Agent", "nodusdns-bouncer/1")
	res, err := m.HTTP.Do(r)
	if err != nil {
		return s, ErrDown
	}
	defer res.Body.Close()
	switch {
	case res.StatusCode == http.StatusForbidden || res.StatusCode == http.StatusUnauthorized:
		return s, ErrRefused
	case res.StatusCode != http.StatusOK:
		return s, ErrAnswer
	}
	b, err := io.ReadAll(io.LimitReader(res.Body, maxBody))
	if err != nil {
		return s, ErrDown
	}
	var raw map[string]json.RawMessage
	if json.Unmarshal(b, &raw) != nil || raw["new"] == nil || json.Unmarshal(b, &s) != nil {
		return s, ErrAnswer
	}
	return s, nil
}

// prefix: address or network to block; false for what cannot be
// applied to DNS (countries, users, captcha) or is too wide.
func (d decision) prefix() (netip.Prefix, bool) {
	if s := strings.ToLower(d.Scope); s != "ip" && s != "range" || !strings.EqualFold(d.Type, "ban") {
		return netip.Prefix{}, false
	}
	p, err := netip.ParsePrefix(d.Value)
	if err != nil {
		a, err := netip.ParseAddr(d.Value)
		if err != nil || a.Zone() != "" {
			return p, false
		}
		a = a.Unmap()
		p = netip.PrefixFrom(a, a.BitLen())
	}
	p = p.Masked()
	if p.Addr().Is4() && p.Bits() < 8 || p.Addr().Is6() && p.Bits() < 16 || p.Addr().Is4In6() {
		return p, false
	}
	return p, true
}

// Refresh updates the list; full = from scratch, otherwise only the news.
// If CrowdSec does not answer the previous addresses stay, each until its
// expiry.
func (m *Manager) Refresh(ctx context.Context, full bool) error {
	m.run.Lock()
	defer m.run.Unlock()
	if !m.On() {
		m.mu.Lock()
		m.entries, m.started, m.status = map[int64]entry{}, false, Status{}
		m.mu.Unlock()
		return m.write()
	}
	if m.key() == "" {
		return nil
	}
	m.mu.Lock()
	full = full || !m.started
	m.mu.Unlock()
	s, err := m.fetch(ctx, m.url(), m.key(), full)
	now := time.Now()
	m.mu.Lock()
	if err != nil {
		m.started = false // on return start again from the full list
		m.status.Err = err.Error()
	} else {
		if full {
			m.entries = map[int64]entry{}
		}
		for _, d := range s.Deleted {
			delete(m.entries, d.ID)
		}
		for _, d := range s.New {
			p, ok := d.prefix()
			dur, derr := time.ParseDuration(d.Duration)
			if ok && derr == nil && dur > 0 && len(m.entries) < maxEntries {
				local := slices.Contains(localOrigins, strings.ToLower(d.Origin))
				why := ""
				if local {
					why = d.Scenario
					if len(why) > 80 {
						why = why[:80]
					}
				}
				m.entries[d.ID] = entry{p, now.Add(dur), local, why}
			}
		}
		m.started, m.status.Err, m.status.At = true, "", now
	}
	for id, e := range m.entries {
		if now.After(e.till) {
			delete(m.entries, id)
		}
	}
	m.mu.Unlock()
	if werr := m.write(); werr != nil {
		m.mu.Lock()
		m.status.Err = werr.Error()
		m.mu.Unlock()
		return werr
	}
	return err
}

// write: the list in a new file, then its name in the index. So dnsdist
// knows whether it changed without rereading all of it.
func (m *Manager) write() error {
	m.mu.Lock()
	nets := make([]string, 0, len(m.entries))
	for _, e := range m.entries {
		nets = append(nets, e.net.String())
	}
	m.mu.Unlock()
	slices.Sort(nets)
	nets = slices.Compact(nets)
	m.mu.Lock()
	m.status.Count = len(nets)
	m.mu.Unlock()
	txt := strings.Join(nets, "\n")
	if m.RunDir == "" {
		if txt == "" {
			return nil
		}
		return ErrRun
	}
	idx := filepath.Join(m.RunDir, indexFile)
	if _, err := os.Stat(idx); err == nil && txt == m.written {
		return nil
	} else if err != nil && txt == "" {
		return nil // never used: no file
	}
	name := fmt.Sprintf("%s%d.txt", listPrefix, time.Now().UnixNano())
	if err := os.WriteFile(filepath.Join(m.RunDir, name), []byte(txt+"\n"), 0o644); err != nil {
		return err
	}
	if err := os.WriteFile(idx+".tmp", []byte(name+"\n"), 0o644); err != nil {
		return err
	}
	if err := os.Rename(idx+".tmp", idx); err != nil {
		return err
	}
	m.written = txt
	// the previous one stays one round, in case dnsdist is reading it right now
	old, _ := filepath.Glob(filepath.Join(m.RunDir, listPrefix+"*.txt"))
	slices.Sort(old)
	for i := 0; i < len(old)-2; i++ {
		os.Remove(old[i])
	}
	return nil
}

func (m *Manager) Run(ctx context.Context) {
	t := time.NewTimer(2 * time.Second)
	defer t.Stop()
	last := ""
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		msg := ""
		if err := m.Refresh(ctx, false); err != nil {
			msg = err.Error()
		}
		if msg != last && msg != "" && ctx.Err() == nil {
			log.Printf("CrowdSec: %s", msg)
		}
		last = msg
		t.Reset(Every)
	}
}

// ---- Unblock: "machine" credential ----

// SaveMachine tries the machine name and password and, if CrowdSec
// accepts them, saves them. Empty pass = the previous one (with the same name); empty name
// and password = remove the credential.
func (m *Manager) SaveMachine(ctx context.Context, login, pass string) error {
	login, pass = strings.TrimSpace(login), strings.TrimSpace(pass)
	if login == "" && pass == "" {
		for _, k := range []string{"crowdsec_machine", "crowdsec_machine_pass"} {
			if err := m.St.SetSetting(k, ""); err != nil {
				return err
			}
		}
		return nil
	}
	if !validMachine(login) {
		return ErrMachine
	}
	if pass == "" {
		oldLogin, oldPass := m.machine()
		if oldPass == "" || oldLogin != login {
			return ErrMachine
		}
		pass = oldPass
	}
	if _, err := m.login(ctx, login, pass); err != nil {
		return err
	}
	for k, v := range map[string]string{"crowdsec_machine": login, "crowdsec_machine_pass": pass} {
		if err := m.St.SetSetting(k, v); err != nil {
			return err
		}
	}
	return nil
}

func validMachine(s string) bool {
	if s == "" || len(s) > 64 {
		return false
	}
	for _, c := range s {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.ContainsRune("._-", c)) {
			return false
		}
	}
	return true
}

// login: a token for the decisions API (short-lived, not saved).
func (m *Manager) login(ctx context.Context, login, pass string) (string, error) {
	body, _ := json.Marshal(map[string]any{"machine_id": login, "password": pass, "scenarios": []string{}})
	r, err := http.NewRequestWithContext(ctx, "POST", m.url()+"/v1/watchers/login", strings.NewReader(string(body)))
	if err != nil {
		return "", ErrURL
	}
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("User-Agent", "nodusdns-bouncer/1")
	res, err := m.HTTP.Do(r)
	if err != nil {
		return "", ErrDown
	}
	defer res.Body.Close()
	switch {
	case res.StatusCode == http.StatusUnauthorized || res.StatusCode == http.StatusForbidden:
		return "", ErrMachineRefused
	case res.StatusCode != http.StatusOK:
		return "", ErrAnswer
	}
	var tok struct {
		Token string `json:"token"`
	}
	if json.NewDecoder(io.LimitReader(res.Body, 1<<20)).Decode(&tok) != nil || tok.Token == "" {
		return "", ErrAnswer
	}
	return tok.Token, nil
}

// Unban removes from CrowdSec all bans on an address or a network (also
// the community ones) and removes it at once from the dnsdist list too.
// It tells which network it unblocked and how many bans it removed.
func (m *Manager) Unban(ctx context.Context, value string) (string, int, error) {
	p, err := netip.ParsePrefix(strings.TrimSpace(value))
	if err != nil {
		a, aerr := netip.ParseAddr(strings.TrimSpace(value))
		if aerr != nil || a.Zone() != "" {
			return "", 0, ErrUnbanIP
		}
		a = a.Unmap()
		p = netip.PrefixFrom(a, a.BitLen())
	}
	p = p.Masked()
	login, pass := m.machine()
	if login == "" || pass == "" {
		return "", 0, ErrNoMachine
	}
	tok, err := m.login(ctx, login, pass)
	if err != nil {
		return "", 0, err
	}
	q := url.Values{}
	if p.IsSingleIP() {
		q.Set("ip", p.Addr().String())
	} else {
		q.Set("range", p.String())
	}
	r, err := http.NewRequestWithContext(ctx, "DELETE", m.url()+"/v1/decisions?"+q.Encode(), nil)
	if err != nil {
		return "", 0, ErrURL
	}
	r.Header.Set("Authorization", "Bearer "+tok)
	r.Header.Set("User-Agent", "nodusdns-bouncer/1")
	res, err := m.HTTP.Do(r)
	if err != nil {
		return "", 0, ErrDown
	}
	defer res.Body.Close()
	if res.StatusCode == http.StatusUnauthorized || res.StatusCode == http.StatusForbidden {
		return "", 0, ErrMachineRefused
	}
	if res.StatusCode != http.StatusOK {
		return "", 0, ErrAnswer
	}
	var out struct {
		N json.Number `json:"nbDeleted"`
	}
	if json.NewDecoder(io.LimitReader(res.Body, 1<<20)).Decode(&out) != nil {
		return "", 0, ErrAnswer
	}
	n, _ := out.N.Int64()
	name := strings.TrimSuffix(strings.TrimSuffix(p.String(), "/32"), "/128")
	m.mu.Lock()
	for id, e := range m.entries {
		if e.net == p {
			delete(m.entries, id)
		}
	}
	m.mu.Unlock()
	return name, int(n), m.write()
}
