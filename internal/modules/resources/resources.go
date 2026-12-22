// Package resources: official «Server resources» module. When on, it puts on the
// dashboard a tile with CPU, RAM and network traffic of the server, how much
// of it the nodusDNS services use (nodusdns, dnsdist, Recursor) and the charts
// of the last 24 hours.
//
// It reads only files in /proc (stat, meminfo, net/dev, net/route and the stat of the
// three services): no commands, no extra permissions. The history is one
// sample per minute for 24 hours, in memory only (about 50 KB): it is reset
// at restart and freed when the module turns off. When off it reads
// nothing and keeps nothing.
//
// Configuration: {"interface": ""}; empty = the one of the default route.
package resources

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"nodusdns/internal/i18n"
	"nodusdns/internal/plugins"
)

// Module ID.
const ID = "resources"

// Ring: samples kept (one per minute, 24 hours).
const Ring = 24 * 60

func init() { plugins.Register(mod) }

var mod = &Module{proc: "/proc"}

// Module: the resources module.
type Module struct {
	proc string // root of /proc (the tests use a fake folder)
	now  func() time.Time

	mu      sync.Mutex
	ring    []point // nil until the module runs
	next    int     // slot of the next sample in ring
	ringRef *raw    // reading of the last sample
	liveRef *raw    // reading of the last opening of the dashboard
	pids    map[int]string
}

// Config: the module configuration.
type Config struct {
	Iface string `json:"interface"`
}

// raw: a reading of the counters (compared with the previous one).
type raw struct {
	at          time.Time
	busy, total uint64 // jiffies of all CPUs
	memTotal    uint64 // kB
	memAvail    uint64 // kB
	iface       string
	rx, tx      uint64 // byte
	svc         map[int]uint64
	svcRSS      uint64 // byte
	ifaceOK, ok bool
}

// point: a sample of the history.
type point struct {
	t      int64
	cpu    float32 // % of the machine
	svcCPU float32 // % of the machine used by the services
	ram    float32 // % used
	rx, tx float32 // byte/s
	svcRSS uint32  // kB
}

// stats: values between two readings.
type stats struct {
	cpu, svcCPU, ram float64
	rx, tx           float64
	ok, netOK        bool
}

// Manifest: like plugin.json.
func (*Module) Manifest() plugins.Manifest {
	return plugins.Manifest{
		ID:          ID,
		Name:        "Server resources",
		Version:     "1.0",
		Description: "Dashboard tile with the server's CPU, RAM and bandwidth, how much of them the nodusDNS services use, and the charts of the last 24 hours. In memory only (about 50 KB); when off it costs nothing.",
		Author:      "nodusDNS",
		Config:      json.RawMessage(`{"interface": ""}`),
	}
}

func (m *Module) clock() time.Time {
	if m.now != nil {
		return m.now()
	}
	return time.Now()
}

func conf(b json.RawMessage) Config {
	var c Config
	json.Unmarshal(b, &c)
	return c
}

// Tick: one sample per minute in the history.
func (m *Module) Tick(_ context.Context, in plugins.Input) (plugins.Output, error) {
	c := conf(in.Config)
	m.mu.Lock()
	defer m.mu.Unlock()
	r := m.read(c.Iface)
	if !r.ok {
		return plugins.Output{Log: "cannot read " + filepath.Join(m.proc, "stat")}, nil
	}
	if m.ring == nil {
		m.ring = make([]point, 0, Ring)
	}
	// the Plugin page starts extra rounds: one per minute is enough
	if m.ringRef != nil && r.at.Sub(m.ringRef.at) < 50*time.Second {
		return plugins.Output{}, nil
	}
	if m.ringRef != nil {
		s := diff(m.ringRef, &r)
		if s.ok {
			p := point{t: r.at.Unix(), cpu: float32(s.cpu), svcCPU: float32(s.svcCPU), ram: float32(s.ram),
				rx: float32(s.rx), tx: float32(s.tx), svcRSS: uint32(r.svcRSS >> 10)}
			if len(m.ring) < Ring {
				m.ring = append(m.ring, p)
			} else {
				m.ring[m.next] = p
			}
			m.next = (m.next + 1) % Ring
		}
	}
	m.ringRef = &r
	return plugins.Output{}, nil
}

// Stop: off, everything is freed.
func (m *Module) Stop() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.ring, m.next, m.ringRef, m.liveRef, m.pids = nil, 0, nil, nil, nil
}

// Tile: the tile with the current values and the history.
func (m *Module) Tile(config json.RawMessage) *plugins.Tile {
	c := conf(config)
	m.mu.Lock()
	defer m.mu.Unlock()
	r := m.read(c.Iface)
	if !r.ok {
		return nil
	}
	// now = since the last opening of the dashboard (it reloads every 10 s),
	// or since the last sample if too much or too little time has passed
	ref := m.liveRef
	if ref == nil || r.at.Sub(ref.at) < 2*time.Second || r.at.Sub(ref.at) > 5*time.Minute {
		ref = m.ringRef
	}
	var s stats
	if ref != nil && r.at.Sub(ref.at) >= time.Second {
		s = diff(ref, &r)
	}
	if m.liveRef == nil || r.at.Sub(m.liveRef.at) >= 2*time.Second {
		m.liveRef = &r
	}
	t := &plugins.Tile{Title: i18n.N("Server resources"),
		Note: i18n.N("Values from the last few seconds; history kept only in memory, reset on restart.")}
	cpu, svcCPU := "—", "—"
	if s.ok {
		cpu, svcCPU = perc(s.cpu), perc(s.svcCPU)
	}
	t.Items = append(t.Items, plugins.TileItem{Label: "CPU", Value: cpu, Detail: i18n.N("nodusDNS services %s"), Arg: svcCPU,
		Tip: i18n.N("Usage of all the server's CPUs. The nodusDNS services are nodusdns, dnsdist and Recursor."), Warn: s.ok && s.cpu >= 90})
	ram := "—"
	ramPct := 0.0
	if r.memTotal > 0 {
		used := r.memTotal - min(r.memAvail, r.memTotal)
		ramPct = float64(used) * 100 / float64(r.memTotal)
		ram = gb(used<<10) + " / " + gb(r.memTotal<<10)
	}
	t.Items = append(t.Items, plugins.TileItem{Label: "RAM", Value: ram, Detail: i18n.N("nodusDNS services %s"), Arg: mb(r.svcRSS),
		Tip: i18n.N("RAM in use (total minus available) out of the total. Below: memory used by nodusdns, dnsdist and Recursor."), Warn: ramPct >= 90})
	net := "—"
	if s.netOK {
		net = "↓ " + bits(s.rx) + " · ↑ " + bits(s.tx)
	}
	iface := r.iface
	if iface == "" {
		iface = "—"
	}
	t.Items = append(t.Items, plugins.TileItem{Label: i18n.N("Network"), Value: net, Detail: i18n.N("interface %s"), Arg: iface,
		Tip: i18n.N("Incoming (↓) and outgoing (↑) traffic on the interface, in bits per second. Chosen in the module's configuration.")})
	t.Charts = m.charts(r.at)
	return t
}

// charts: charts of the last 24 hours (none if the history is empty).
func (m *Module) charts(now time.Time) []plugins.TileChart {
	if len(m.ring) < 2 {
		return nil
	}
	pts := make([]point, 0, len(m.ring))
	if len(m.ring) < Ring {
		pts = append(pts, m.ring...)
	} else {
		pts = append(append(pts, m.ring[m.next:]...), m.ring[:m.next]...)
	}
	start := now.Add(-24 * time.Hour).Unix()
	var maxNet float64
	for _, p := range pts {
		maxNet = math.Max(maxNet, math.Max(float64(p.rx), float64(p.tx)))
	}
	line := func(name, class string, v func(point) float64, max float64) plugins.TileLine {
		l := plugins.TileLine{Name: name, Class: class}
		var prev int64
		for _, p := range pts {
			if p.t < start {
				continue
			}
			if prev != 0 && p.t-prev > 150 { // nodusDNS stopped: gap in the line
				l.X, l.Y = append(l.X, -1), append(l.Y, 0)
			}
			prev = p.t
			y := 0.0
			if max > 0 {
				y = math.Min(v(p)/max, 1)
			}
			l.X = append(l.X, float64(p.t-start)/(24*3600))
			l.Y = append(l.Y, y)
		}
		return l
	}
	return []plugins.TileChart{
		{Label: "CPU", Max: "100 %", Lines: []plugins.TileLine{
			line(i18n.N("server"), "blue", func(p point) float64 { return float64(p.cpu) }, 100),
			line(i18n.N("nodusDNS services"), "green", func(p point) float64 { return float64(p.svcCPU) }, 100)}},
		{Label: "RAM", Max: "100 %", Lines: []plugins.TileLine{
			line(i18n.N("used"), "blue", func(p point) float64 { return float64(p.ram) }, 100)}},
		{Label: i18n.N("Network"), Max: bits(maxNet), Lines: []plugins.TileLine{
			line("↓", "blue", func(p point) float64 { return float64(p.rx) }, maxNet),
			line("↑", "red", func(p point) float64 { return float64(p.tx) }, maxNet)}},
	}
}

// Texts: the translation keys of the module (checked by the panel
// translation test).
var Texts = []string{"Server resources", "Values from the last few seconds; history kept only in memory, reset on restart.",
	"nodusDNS services %s", "Usage of all the server's CPUs. The nodusDNS services are nodusdns, dnsdist and Recursor.",
	"RAM in use (total minus available) out of the total. Below: memory used by nodusdns, dnsdist and Recursor.",
	"Network", "interface %s", "Incoming (↓) and outgoing (↑) traffic on the interface, in bits per second. Chosen in the module's configuration.",
	"server", "nodusDNS services", "used"}

// diff: average values between two readings.
func diff(a, b *raw) stats {
	var s stats
	dt := b.at.Sub(a.at).Seconds()
	if dt <= 0 || b.total <= a.total || b.busy < a.busy {
		return s
	}
	tot := float64(b.total - a.total)
	s.cpu = float64(b.busy-a.busy) * 100 / tot
	var svc uint64
	for pid, v := range b.svc {
		if old, ok := a.svc[pid]; ok && v >= old {
			svc += v - old
		}
	}
	s.svcCPU = math.Min(float64(svc)*100/tot, 100)
	if b.memTotal > 0 {
		s.ram = float64(b.memTotal-min(b.memAvail, b.memTotal)) * 100 / float64(b.memTotal)
	}
	if a.ifaceOK && b.ifaceOK && a.iface == b.iface && b.rx >= a.rx && b.tx >= a.tx {
		s.rx, s.tx, s.netOK = float64(b.rx-a.rx)*8/dt, float64(b.tx-a.tx)*8/dt, true
	}
	s.ok = true
	return s
}

// read: a reading of the counters.
func (m *Module) read(iface string) raw {
	r := raw{at: m.clock()}
	b, err := os.ReadFile(filepath.Join(m.proc, "stat"))
	if err != nil {
		return r
	}
	line, _, _ := bytes.Cut(b, []byte{'\n'})
	f := bytes.Fields(line)
	if len(f) < 5 || string(f[0]) != "cpu" {
		return r
	}
	for i, x := range f[1:] {
		if i >= 8 { // guest and guest_nice are already in user and nice
			break
		}
		v := num(x)
		r.total += v
		if i != 3 && i != 4 { // idle, iowait
			r.busy += v
		}
	}
	r.ok = true
	if b, err := os.ReadFile(filepath.Join(m.proc, "meminfo")); err == nil {
		sc := bufio.NewScanner(bytes.NewReader(b))
		for sc.Scan() {
			l := sc.Bytes()
			if v, ok := bytes.CutPrefix(l, []byte("MemTotal:")); ok {
				r.memTotal = num(bytes.Fields(v)[0])
			} else if v, ok := bytes.CutPrefix(l, []byte("MemAvailable:")); ok {
				r.memAvail = num(bytes.Fields(v)[0])
			}
		}
	}
	if iface == "" {
		iface = m.defaultIface()
	}
	r.iface = iface
	if iface != "" {
		if b, err := os.ReadFile(filepath.Join(m.proc, "net/dev")); err == nil {
			sc := bufio.NewScanner(bytes.NewReader(b))
			for sc.Scan() {
				name, rest, ok := bytes.Cut(sc.Bytes(), []byte{':'})
				if !ok || string(bytes.TrimSpace(name)) != iface {
					continue
				}
				if ff := bytes.Fields(rest); len(ff) >= 9 {
					r.rx, r.tx, r.ifaceOK = num(ff[0]), num(ff[8]), true
				}
			}
		}
	}
	m.readServices(&r)
	return r
}

// defaultIface: the interface of the IPv4 default route.
func (m *Module) defaultIface() string {
	b, err := os.ReadFile(filepath.Join(m.proc, "net/route"))
	if err != nil {
		return ""
	}
	for _, l := range strings.Split(string(b), "\n")[1:] {
		f := strings.Fields(l)
		if len(f) > 2 && f[1] == "00000000" {
			return f[0]
		}
	}
	return ""
}

// followed services: process name (comm) → group
var services = map[string]bool{"nodusdns": true, "dnsdist": true, "pdns_recursor": true}

// readServices: CPU (jiffies) and RSS of the service processes. The PIDs are
// looked up in /proc only when one disappears or changes (restart).
func (m *Module) readServices(r *raw) {
	r.svc = map[int]uint64{}
	for again := 0; again < 2; again++ {
		if m.pids == nil {
			m.findPIDs()
		}
		lost := false
		for pid, name := range m.pids {
			cpu, rss, comm, ok := m.procStat(pid)
			if !ok || comm != name {
				lost = true
				break
			}
			r.svc[pid] = cpu
			r.svcRSS += rss
		}
		if !lost {
			return
		}
		m.pids = nil
		r.svc, r.svcRSS = map[int]uint64{}, 0
	}
}

func (m *Module) findPIDs() {
	m.pids = map[int]string{}
	ents, _ := os.ReadDir(m.proc)
	for _, e := range ents {
		pid, err := strconv.Atoi(e.Name())
		if err != nil {
			continue
		}
		b, err := os.ReadFile(filepath.Join(m.proc, e.Name(), "comm"))
		if err != nil {
			continue
		}
		if c := strings.TrimSpace(string(b)); services[c] {
			m.pids[pid] = c
		}
	}
}

var pageSize = uint64(os.Getpagesize())

// procStat: utime+stime, RSS in bytes and name of a process.
func (m *Module) procStat(pid int) (cpu, rss uint64, comm string, ok bool) {
	b, err := os.ReadFile(filepath.Join(m.proc, strconv.Itoa(pid), "stat"))
	if err != nil {
		return
	}
	i, j := bytes.IndexByte(b, '('), bytes.LastIndexByte(b, ')')
	if i < 0 || j < i || j+2 > len(b) {
		return
	}
	f := bytes.Fields(b[j+2:]) // from field 3 (state) on
	if len(f) < 22 {
		return
	}
	return num(f[11]) + num(f[12]), num(f[21]) * pageSize, string(b[i+1 : j]), true
}

func num(b []byte) uint64 {
	v, _ := strconv.ParseUint(string(b), 10, 64)
	return v
}

func perc(v float64) string {
	if v < 10 {
		return fmt.Sprintf("%.1f %%", v)
	}
	return fmt.Sprintf("%.0f %%", v)
}

func gb(b uint64) string { return fmt.Sprintf("%.1f GB", float64(b)/(1<<30)) }

func mb(b uint64) string { return fmt.Sprintf("%d MB", (b+(1<<19))>>20) }

func bits(v float64) string {
	switch {
	case v >= 1e9:
		return fmt.Sprintf("%.1f Gbit/s", v/1e9)
	case v >= 1e6:
		return fmt.Sprintf("%.1f Mbit/s", v/1e6)
	case v >= 1e3:
		return fmt.Sprintf("%.0f kbit/s", v/1e3)
	}
	return fmt.Sprintf("%.0f bit/s", v)
}
