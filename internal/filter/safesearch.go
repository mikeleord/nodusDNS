package filter

// Safe search: search engines and YouTube are sent to their
// filtered version, as AdGuard Home does. nodusDNS answers
// directly with the IPs of the safe version (safe.cdb, read by
// dnsdist), renewed every hour; the other record types (e.g. HTTPS)
// get an empty answer, so the browser cannot get around it.

import (
	"context"
	"errors"
	"fmt"
	"log"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"nodusdns/internal/cdb"
)

type SafeMode struct {
	ID, Name, Target string
}

type SafeEngine struct {
	ID, Name, Descr string
	Names           []string
	Modes           []SafeMode // the first one is the default
}

// googleDomains: from https://www.google.com/supported_domains
var googleDomains = []string{
	"google.ad", "google.ae", "google.al", "google.am", "google.as", "google.at", "google.az",
	"google.ba", "google.be", "google.bf", "google.bg", "google.bi", "google.bj", "google.bs",
	"google.bt", "google.by", "google.ca", "google.cat", "google.cd", "google.cf", "google.cg",
	"google.ch", "google.ci", "google.cl", "google.cm", "google.cn", "google.co.ao", "google.co.bw",
	"google.co.ck", "google.co.cr", "google.co.id", "google.co.il", "google.co.in", "google.co.jp",
	"google.co.ke", "google.co.kr", "google.co.ls", "google.com", "google.co.ma", "google.com.af",
	"google.com.ag", "google.com.ar", "google.com.au", "google.com.bd", "google.com.bh",
	"google.com.bn", "google.com.bo", "google.com.br", "google.com.bz", "google.com.co",
	"google.com.cu", "google.com.cy", "google.com.do", "google.com.ec", "google.com.eg",
	"google.com.et", "google.com.fj", "google.com.gh", "google.com.gi", "google.com.gt",
	"google.com.hk", "google.com.jm", "google.com.kh", "google.com.kw", "google.com.lb",
	"google.com.ly", "google.com.mm", "google.com.mt", "google.com.mx", "google.com.my",
	"google.com.na", "google.com.ng", "google.com.ni", "google.com.np", "google.com.om",
	"google.com.pa", "google.com.pe", "google.com.pg", "google.com.ph", "google.com.pk",
	"google.com.pr", "google.com.py", "google.com.qa", "google.com.sa", "google.com.sb",
	"google.com.sg", "google.com.sl", "google.com.sv", "google.com.tj", "google.com.tr",
	"google.com.tw", "google.com.ua", "google.com.uy", "google.com.vc", "google.com.vn",
	"google.co.mz", "google.co.nz", "google.co.th", "google.co.tz", "google.co.ug", "google.co.uk",
	"google.co.uz", "google.co.ve", "google.co.vi", "google.co.za", "google.co.zm", "google.co.zw",
	"google.cv", "google.cz", "google.de", "google.dj", "google.dk", "google.dm", "google.dz",
	"google.ee", "google.es", "google.fi", "google.fm", "google.fr", "google.ga", "google.ge",
	"google.gg", "google.gl", "google.gm", "google.gr", "google.gy", "google.hn", "google.hr",
	"google.ht", "google.hu", "google.ie", "google.im", "google.iq", "google.is", "google.it",
	"google.je", "google.jo", "google.kg", "google.ki", "google.kz", "google.la", "google.li",
	"google.lk", "google.lt", "google.lu", "google.lv", "google.md", "google.me", "google.mg",
	"google.mk", "google.ml", "google.mn", "google.mu", "google.mv", "google.mw", "google.ne",
	"google.nl", "google.no", "google.nr", "google.nu", "google.pl", "google.pn", "google.ps",
	"google.pt", "google.ro", "google.rs", "google.ru", "google.rw", "google.sc", "google.se",
	"google.sh", "google.si", "google.sk", "google.sm", "google.sn", "google.so", "google.sr",
	"google.st", "google.td", "google.tg", "google.tl", "google.tm", "google.tn", "google.to",
	"google.tt", "google.vu", "google.ws",
}

var SafeEngines = []SafeEngine{
	{ID: "google", Name: "Google", Descr: "SafeSearch enforced on all national versions of Google.",
		Names: wwwAndBare(googleDomains),
		Modes: []SafeMode{{"on", "on", "forcesafesearch.google.com"}}},
	{ID: "bing", Name: "Bing", Descr: "Strict search (also applies to Ecosia and others based on Bing).",
		Names: []string{"bing.com", "www.bing.com", "cn.bing.com"},
		Modes: []SafeMode{{"on", "on", "strict.bing.com"}}},
	{ID: "duckduckgo", Name: "DuckDuckGo", Descr: "Strict safe search.",
		Names: []string{"duckduckgo.com", "www.duckduckgo.com", "start.duckduckgo.com", "html.duckduckgo.com", "lite.duckduckgo.com"},
		Modes: []SafeMode{{"on", "on", "safe.duckduckgo.com"}}},
	{ID: "youtube", Name: "YouTube", Descr: "Restricted mode: hides adult videos and comments.",
		Names: []string{"www.youtube.com", "m.youtube.com", "youtube.com", "youtubei.googleapis.com",
			"youtube.googleapis.com", "www.youtube-nocookie.com"},
		Modes: []SafeMode{{"moderate", "moderate", "restrictmoderate.youtube.com"}, {"strict", "strict", "restrict.youtube.com"}}},
}

// fallback: addresses published by Google, used if the Recursor does not answer
var safeFallback = map[string][]string{
	"forcesafesearch.google.com":   {"216.239.38.120", "2001:4860:4802:32::78"},
	"restrict.youtube.com":         {"216.239.38.120", "2001:4860:4802:32::78"},
	"restrictmoderate.youtube.com": {"216.239.38.119", "2001:4860:4802:32::77"},
}

func wwwAndBare(ds []string) []string {
	out := make([]string, 0, 2*len(ds))
	for _, d := range ds {
		out = append(out, d, "www."+d)
	}
	return out
}

// SafeSetting: mode chosen for an engine ("" = off).
func (m *Manager) SafeSetting(id string) string { return m.st.Setting("safe_"+id, "") }

func (m *Manager) SetSafe(id, mode string) error {
	for _, e := range SafeEngines {
		if e.ID != id {
			continue
		}
		ok := mode == ""
		for _, md := range e.Modes {
			ok = ok || md.ID == mode
		}
		if !ok {
			return fmt.Errorf("mode %q not valid for %s", mode, e.Name)
		}
		if err := m.st.SetSetting("safe_"+id, mode); err != nil {
			return err
		}
		return m.WriteSafe()
	}
	return fmt.Errorf("unknown engine %q", id)
}

// WriteSafe resolves the targets and writes safe.cdb (records.cdb
// format).
func (m *Manager) WriteSafe() error {
	m.safeMu.Lock()
	m.safeMiss = false
	m.safeMu.Unlock()
	err := m.writeSafeFile(filepath.Join(m.dir, "safe.cdb"), m.SafeSetting)
	// for the profiles with safe search: all engines, with the mode
	// chosen for the network or the first available
	err = errors.Join(err, m.writeSafeFile(filepath.Join(m.dir, "safe_profile.cdb"), func(id string) string {
		if v := m.SafeSetting(id); v != "" {
			return v
		}
		for _, e := range SafeEngines {
			if e.ID == id {
				return e.Modes[0].ID
			}
		}
		return ""
	}))
	m.safeMu.Lock()
	m.safeLast = time.Now()
	m.safeMu.Unlock()
	return err
}

// safeDue: the addresses are renewed every hour, or at the next check when one
// is missing (at the first start the DNS is not ready yet).
func (m *Manager) safeDue() bool {
	m.safeMu.Lock()
	defer m.safeMu.Unlock()
	age := time.Since(m.safeLast)
	return age >= time.Hour || m.safeMiss && age >= 9*time.Minute
}

// writeSafeFile: modeOf gives the mode chosen for each engine ("" = off).
func (m *Manager) writeSafeFile(path string, modeOf func(id string) string) error {
	m.safeMu.Lock()
	defer m.safeMu.Unlock()
	if m.safeIPs == nil {
		m.safeIPs, m.safeAt = map[string][]string{}, map[string]time.Time{}
	}
	vals := map[string]string{}
	for _, e := range SafeEngines {
		mode := modeOf(e.ID)
		if mode == "" {
			continue
		}
		var target string
		for _, md := range e.Modes {
			if md.ID == mode {
				target = md.Target
			}
		}
		if target == "" {
			continue
		}
		ips := m.resolveSafe(target)
		if len(ips) == 0 {
			m.safeMiss = true
			log.Printf("safe search: %s not resolved, %s stays unfiltered", target, e.Name)
			continue
		}
		var a, aaaa []string
		for _, ip := range ips {
			if strings.Contains(ip, ":") {
				aaaa = append(aaaa, ip)
			} else {
				a = append(a, ip)
			}
		}
		var parts []string
		if len(a) > 0 {
			parts = append(parts, "A="+strings.Join(a, ","))
		}
		if len(aaaa) > 0 {
			parts = append(parts, "AAAA="+strings.Join(aaaa, ","))
		}
		v := strings.Join(parts, ";")
		for _, n := range e.Names {
			vals[n] = v
		}
	}
	keys := make([]string, 0, len(vals))
	for k := range vals {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	bv := make([][]byte, len(keys))
	for i, k := range keys {
		bv[i] = []byte(vals[k])
	}
	return cdb.WriteFileValues(path, keys, bv)
}

// resolveSafe: IP of the target; if resolution fails it uses the
// last known ones or the published ones.
func (m *Manager) resolveSafe(target string) []string {
	// recently resolved
	if ips := m.safeIPs[target]; len(ips) > 0 && time.Since(m.safeAt[target]) < 50*time.Minute {
		return ips
	}
	if m.Resolve != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		ips, err := m.Resolve(ctx, target)
		cancel()
		if err == nil && len(ips) > 0 {
			m.safeIPs[target] = ips
			m.safeAt[target] = time.Now()
			return ips
		}
	}
	if ips := m.safeIPs[target]; len(ips) > 0 {
		return ips
	}
	return safeFallback[target]
}
