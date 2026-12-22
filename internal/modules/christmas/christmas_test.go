package christmas

import (
	"archive/zip"
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"nodusdns/internal/plugins"
)

func TestInPeriod(t *testing.T) {
	for _, c := range []struct {
		md, from, to string
		want         bool
	}{
		{"12-08", "12-01", "12-31", true},
		{"11-30", "12-01", "12-31", false},
		{"01-02", "12-20", "01-06", true},
		{"01-07", "12-20", "01-06", false},
		{"07-01", "", "", true},
	} {
		if got := inPeriod(c.md, c.from, c.to); got != c.want {
			t.Errorf("inPeriod(%q, %q, %q) = %v", c.md, c.from, c.to, got)
		}
	}
}

// The official module in the manager: listed as official, it
// turns on without granting permissions, the banner shows in the period and disappears
// outside it and when off; it cannot be removed or installed over.
func TestModuleInManager(t *testing.T) {
	dir := t.TempDir()
	m, err := plugins.Open(filepath.Join(dir, "plugins"), dir, plugins.Host{})
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	at := func(s string) {
		tm, _ := time.ParseInLocation("2006-01-02 15:04", s, time.Local)
		m.Now = func() time.Time { return tm }
		m.Tick(context.Background())
	}
	l := m.List()
	if len(l) != 1 || l[0].ID != ID || !l[0].Official || l[0].Enabled {
		t.Fatalf("list: %+v", l)
	}
	at("2026-12-08 10:00")
	if b := m.Banners(); len(b) != 0 {
		t.Fatalf("banner while off: %v", b)
	}
	if err := m.Enable(ID, nil); err != nil {
		t.Fatal(err)
	}
	at("2026-12-08 10:00")
	if b := m.Banners(); len(b) != 1 || b[0].Text != "Merry Christmas from nodusDNS! 🎄" || b[0].Plugin != "Christmas greetings" {
		t.Fatalf("banner: %+v", b)
	}
	at("2027-01-02 10:00")
	if b := m.Banners(); len(b) != 0 {
		t.Fatalf("banner out of period: %v", b)
	}
	m.SetConfig(ID, `{"message":"Greetings\nhappy new year","from":"12-20","to":"01-06"}`)
	at("2027-01-02 10:00")
	if b := m.Banners(); len(b) != 1 || b[0].Text != "Greetings happy new year" {
		t.Fatalf("cleaned banner: %+v", b)
	}
	m.SetConfig(ID, `{"message":1}`)
	at("2027-01-02 10:00")
	if b := m.Banners(); len(b) != 0 {
		t.Fatalf("wrong configuration, banner: %v", b)
	}
	if err := m.Disable(ID); err != nil {
		t.Fatal(err)
	}
	at("2026-12-08 10:00")
	if b := m.Banners(); len(b) != 0 {
		t.Fatalf("banner while off: %v", b)
	}
	if err := m.Remove(ID); err == nil {
		t.Fatal("an official module was removed")
	}
	if _, err := m.Install(zipWith(t, `{"id":"christmas","name":"Fake","permissions":["banner"]}`)); err == nil ||
		!strings.Contains(err.Error(), "official nodusDNS module") {
		t.Fatalf("installed over the official module: %v", err)
	}
}

// An old christmas WASM plugin already installed: the official module wins
// (with the previous state and configuration), the WASM is not used and can be
// removed while keeping the module.
func TestOldWasm(t *testing.T) {
	dir := t.TempDir()
	pd := filepath.Join(dir, "plugins", ID)
	os.MkdirAll(pd, 0o700)
	os.WriteFile(filepath.Join(pd, "plugin.json"), []byte(`{"id":"christmas","name":"Old","permissions":["banner"]}`), 0o600)
	os.WriteFile(filepath.Join(pd, "plugin.wasm"), []byte("not wasm"), 0o600)
	os.WriteFile(filepath.Join(pd, "state.json"), []byte(`{"enabled":true,"granted_permissions":["banner"]}`), 0o600)
	os.WriteFile(filepath.Join(pd, "config.json"), []byte(`{"message":"Hello","from":"","to":""}`), 0o600)
	m, err := plugins.Open(filepath.Join(dir, "plugins"), dir, plugins.Host{})
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	p, err := m.Get(ID)
	if err != nil || !p.Official || !p.OldWasm || !p.Enabled || p.Name != "Christmas greetings" {
		t.Fatalf("module with the old WASM: %+v %v", p, err)
	}
	m.Tick(context.Background())
	if p, _ := m.Get(ID); p.LastErr != "" || p.Banner != "Hello" {
		t.Fatalf("round: banner %q, error %q", p.Banner, p.LastErr)
	}
	if err := m.Remove(ID); err != nil {
		t.Fatal(err)
	}
	p, _ = m.Get(ID)
	if p.OldWasm || !p.Enabled {
		t.Fatalf("after removing the WASM: %+v", p)
	}
	if _, err := os.Stat(filepath.Join(pd, "plugin.wasm")); !os.IsNotExist(err) {
		t.Fatal("plugin.wasm still there")
	}
}

func zipWith(t *testing.T, manifest string) []byte {
	t.Helper()
	var buf bytes.Buffer
	z := zip.NewWriter(&buf)
	for name, b := range map[string][]byte{"plugin.json": []byte(manifest), "plugin.wasm": {0, 'a', 's', 'm', 1, 0, 0, 0}} {
		w, _ := z.Create(name)
		w.Write(b)
	}
	z.Close()
	return buf.Bytes()
}
