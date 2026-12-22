package resources

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"nodusdns/internal/plugins"
)

// fakeProc: a fake /proc with counters that can be made to grow.
type fakeProc struct {
	t                  *testing.T
	dir                string
	busy, idle         uint64
	rx, tx             uint64
	recCPU, recRSSPage uint64
}

func (f *fakeProc) write() {
	w := func(name, s string) {
		p := filepath.Join(f.dir, name)
		os.MkdirAll(filepath.Dir(p), 0o755)
		if err := os.WriteFile(p, []byte(s), 0o644); err != nil {
			f.t.Fatal(err)
		}
	}
	w("stat", fmt.Sprintf("cpu  %d 0 0 %d 0 0 0 0 0 0\ncpu0 1 2 3 4 5 6 7 8 0 0\n", f.busy, f.idle))
	w("meminfo", "MemTotal:        8000000 kB\nMemFree:          100000 kB\nMemAvailable:    6000000 kB\n")
	w("net/route", "Iface\tDestination\tGateway\nens18\t0016A8C0\t00000000\nens18\t00000000\t0116A8C0\n")
	w("net/dev", fmt.Sprintf("Inter-|   Receive\n face |bytes\n    lo: 999 1 0 0 0 0 0 0 999 1 0 0 0 0 0 0\n ens18: %d 10 0 0 0 0 0 0 %d 10 0 0 0 0 0 0\n", f.rx, f.tx))
	w("4321/comm", "pdns_recursor\n")
	w("4321/stat", fmt.Sprintf("4321 (pdns_recursor) S 1 1 1 0 -1 0 0 0 0 0 %d 0 0 0 20 0 9 0 100 1000 %d 0\n", f.recCPU, f.recRSSPage))
	w("77/comm", "bash\n")
	w("77/stat", "77 (bash) S 1 1 1 0 -1 0 0 0 0 0 5000 0 0 0 20 0 1 0 100 1000 99999 0\n")
}

func TestTile(t *testing.T) {
	f := &fakeProc{t: t, dir: t.TempDir(), busy: 1000, idle: 9000, recRSSPage: 25600}
	f.write()
	now := time.Date(2026, 12, 16, 10, 0, 0, 0, time.UTC)
	m := &Module{proc: f.dir, now: func() time.Time { return now }}
	cfg := json.RawMessage(`{"interface": ""}`)
	in := plugins.Input{Config: cfg}

	m.Tick(context.Background(), in)
	if len(m.ring) != 0 || m.ringRef == nil {
		t.Fatal("first round: only the reference reading")
	}
	// one minute: 600 jiffies out of 6000 busy (10%), the Recursor 300 (5%),
	// 7.5 MB received = 1 Mbit/s
	now = now.Add(time.Minute)
	f.busy, f.idle, f.recCPU = 1600, 14400, 300
	f.rx, f.tx = 7_500_000, 750_000
	f.write()
	m.Tick(context.Background(), in)
	if len(m.ring) != 1 {
		t.Fatalf("samples %d", len(m.ring))
	}
	p := m.ring[0]
	if p.cpu != 10 || p.svcCPU != 5 || p.ram != 25 || p.rx != 1e6 || p.tx != 1e5 || p.svcRSS != 100*1024 {
		t.Errorf("sample %+v", p)
	}
	// an extra round right after (Plugin page): no sample
	now = now.Add(5 * time.Second)
	m.Tick(context.Background(), in)
	if len(m.ring) != 1 {
		t.Error("two samples in the same minute")
	}

	tile := m.Tile(cfg)
	if tile == nil || len(tile.Items) != 3 {
		t.Fatalf("tile %+v", tile)
	}
	if it := tile.Items[0]; it.Value != "—" { // same counters as 5 s ago: no CPU
		t.Logf("CPU %q", it.Value)
	}
	if it := tile.Items[1]; it.Value != "1.9 GB / 7.6 GB" || it.Arg != "100 MB" {
		t.Errorf("RAM %+v", it)
	}
	if it := tile.Items[2]; it.Arg != "ens18" {
		t.Errorf("network %+v", it)
	}
	// 10 s later, the dashboard reloads: values of those 10 s
	now = now.Add(10 * time.Second)
	f.busy, f.idle = 1600+500, 14400+500 // 50%
	f.rx += 1_250_000                    // 1 Mbit/s
	f.write()
	tile = m.Tile(cfg)
	if v := tile.Items[0].Value; v != "50 %" {
		t.Errorf("CPU now %q", v)
	}
	if v := tile.Items[2].Value; !strings.HasPrefix(v, "↓ 1.0 Mbit/s") {
		t.Errorf("network now %q", v)
	}
	if tile.Charts != nil {
		t.Error("charts with a single sample")
	}

	// 24 and a half hours of samples: the ring keeps Ring slots
	for i := 0; i < Ring+30; i++ {
		now = now.Add(time.Minute)
		f.busy += 600
		f.idle += 5400
		f.write()
		m.Tick(context.Background(), in)
	}
	if len(m.ring) != Ring || cap(m.ring) != Ring {
		t.Errorf("ring %d/%d", len(m.ring), cap(m.ring))
	}
	tile = m.Tile(cfg)
	if len(tile.Charts) != 3 || len(tile.Charts[0].Lines[0].X) < Ring-2 {
		t.Fatalf("charts %+v", tile.Charts)
	}
	for _, x := range tile.Charts[0].Lines[0].X {
		if x < 0 || x > 1 {
			t.Fatalf("x out of scale: %v", x)
		}
	}

	// off: everything freed
	m.Stop()
	if m.ring != nil || m.ringRef != nil || m.pids != nil {
		t.Error("memory not freed")
	}
}

// The Recursor restarts with another PID: it is found again.
func TestNewPID(t *testing.T) {
	f := &fakeProc{t: t, dir: t.TempDir(), busy: 10, idle: 90, recRSSPage: 256}
	f.write()
	m := &Module{proc: f.dir}
	r := m.read("")
	if r.svcRSS != 256*pageSize || m.pids[4321] != "pdns_recursor" || len(m.pids) != 1 {
		t.Fatalf("services %v %d", m.pids, r.svcRSS)
	}
	os.RemoveAll(filepath.Join(f.dir, "4321"))
	os.MkdirAll(filepath.Join(f.dir, "5555"), 0o755)
	os.WriteFile(filepath.Join(f.dir, "5555/comm"), []byte("pdns_recursor\n"), 0o644)
	os.WriteFile(filepath.Join(f.dir, "5555/stat"), []byte("5555 (pdns_recursor) S 1 1 1 0 -1 0 0 0 0 0 1 0 0 0 20 0 9 0 100 1000 512 0\n"), 0o644)
	r = m.read("")
	if r.svcRSS != 512*pageSize || m.pids[5555] == "" {
		t.Errorf("after the restart %v %d", m.pids, r.svcRSS)
	}
}

// The real module registers and is valid.
func TestManifest(t *testing.T) {
	b, _ := json.Marshal(mod.Manifest())
	if _, err := plugins.ParseManifest(b); err != nil {
		t.Fatal(err)
	}
}
