package watch

import (
	"context"
	"database/sql"
	"net/netip"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"nodusdns/internal/store"
)

func TestSilentAndBack(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "w.db"), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if st.WatchHours() != 24 {
		t.Fatalf("default threshold %d", st.WatchHours())
	}
	tab, _ := st.AddWatchDevice(store.WatchDevice{Name: "Tablet Anna", IP: "192.168.1.50", Kind: store.KindChild})
	tel, _ := st.AddWatchDevice(store.WatchDevice{Name: "Luca's phone", IP: "2001:db8::7", Kind: store.KindTeen, Hours: 6})
	st.AddWatchDevice(store.WatchDevice{Name: "Disabled", IP: "192.168.1.60", Kind: store.KindChild})
	devs, _ := st.WatchDevices()
	st.UpdateWatchDevice(devs[0].ID, false, 0) // "Disabled" (comes first in name order)
	if devs[0].Name != "Disabled" {
		t.Fatalf("order: %+v", devs)
	}

	var got []string
	now := time.Now()
	m := New(st, func(_ context.Context, _, text string) error { got = append(got, text); return nil })
	m.Now = func() time.Time { return now }

	// queries: IPv4 (also as ::ffff:a.b.c.d) and IPv6; any other IP does not count
	m.Seen([]byte{192, 168, 1, 50}, 0)
	m.Seen([]byte{0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 7}, 0)
	m.Seen([]byte{10, 0, 0, 1}, 0)
	if s := m.Check(context.Background()); len(s) != 0 {
		t.Fatalf("alerts too early: %v", s)
	}

	// after 7 hours: only the phone (threshold 6 h)
	now = now.Add(7 * time.Hour)
	if s := m.Check(context.Background()); len(s) != 1 || !strings.Contains(s[0], "Luca's phone (teen)") || !strings.Contains(s[0], "6 hours") {
		t.Fatalf("after 7 hours: %v", s)
	}
	if n := st.SilentDevices(); len(n) != 1 || n[0] != "Luca's phone" {
		t.Fatalf("silent: %v", n)
	}
	// no duplicate at the next round
	if s := m.Check(context.Background()); len(s) != 0 {
		t.Fatalf("repeated alert: %v", s)
	}
	// after 25 hours the tablet too (24 h); the "Disabled" one never
	now = now.Add(18 * time.Hour)
	if s := m.Check(context.Background()); len(s) != 1 || !strings.Contains(s[0], "Tablet Anna (child)") {
		t.Fatalf("after 25 hours: %v", s)
	}
	// the phone comes back
	m.Seen([]byte{0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 7}, 0)
	if s := m.Check(context.Background()); len(s) != 1 || !strings.HasPrefix(s[0], "✅ Luca's phone") {
		t.Fatalf("return: %v", s)
	}
	if len(got) != 3 {
		t.Errorf("sent %d alerts: %v", len(got), got)
	}
	// turning the device off clears the alert; Reload removes it from the addresses
	st.UpdateWatchDevice(tab, false, 0)
	m.Reload()
	if n := st.SilentDevices(); len(n) != 0 {
		t.Errorf("still silent: %v", n)
	}
	if _, ok := (*m.ips.Load())[mustAddr("192.168.1.50")]; ok {
		t.Error("device that is off still watched")
	}
	_ = tel
}

func TestThresholdSetting(t *testing.T) {
	st, _ := store.Open(filepath.Join(t.TempDir(), "w.db"), nil)
	defer st.Close()
	st.SetSetting("watch_hours", "48")
	if st.WatchHours() != 48 {
		t.Fatal("threshold not read")
	}
	st.SetSetting("watch_hours", "0")
	if st.WatchHours() != 24 {
		t.Fatal("invalid threshold accepted")
	}
	if Threshold(store.WatchDevice{Hours: 3}, 24) != 3*time.Hour || Threshold(store.WatchDevice{}, 12) != 12*time.Hour {
		t.Fatal("device threshold")
	}
}

func mustAddr(s string) netip.Addr { return netip.MustParseAddr(s) }

// A device of the list: whatever the address, with the name it has there; it
// is not watched any more when it is turned off or deleted there.
func TestFromTheList(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "w.db"), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	dev, _ := st.SaveDevice(store.Device{Name: "Phone", Ident: "phone-aaaaaaaa", Enabled: true})
	id, err := st.AddWatchDevice(store.WatchDevice{Device: dev, Name: "Phone", Kind: store.KindTeen})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.AddWatchDevice(store.WatchDevice{Device: dev, Name: "Phone", Kind: store.KindTeen}); err == nil {
		t.Error("watched twice")
	}
	d, _ := st.Device(dev)
	d.Name = "Anna's phone"
	st.SaveDevice(d)
	now := time.Now()
	m := New(st, nil)
	m.Now = func() time.Time { return now }
	now = now.Add(20 * time.Hour)
	m.Seen([]byte{203, 0, 113, 9}, dev) // from the mobile network
	m.Seen([]byte{203, 0, 113, 9}, dev+1)
	now = now.Add(20 * time.Hour)
	if s := m.Check(t.Context()); len(s) != 0 {
		t.Fatalf("alert although seen: %v", s)
	}
	now = now.Add(5 * time.Hour)
	if s := m.Check(t.Context()); len(s) != 1 || !strings.Contains(s[0], "Anna's phone") {
		t.Fatalf("silent: %v", s)
	}
	if n := st.SilentDevices(); len(n) != 1 || n[0] != "Anna's phone" {
		t.Errorf("silent: %v", n)
	}
	d.Enabled = false
	st.SaveDevice(d)
	st.SetWatchAlerted(id, false)
	if s := m.Check(t.Context()); len(s) != 0 {
		t.Errorf("alert for a device turned off in the list: %v", s)
	}
	st.DeleteDevice(dev)
	if l, _ := st.WatchDevices(); len(l) != 0 {
		t.Errorf("deleted from the list, still watched: %+v", l)
	}
}

// The database of the version before: whoever was watched by IP stays so.
func TestOldDatabase(t *testing.T) {
	path := filepath.Join(t.TempDir(), "w.db")
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`CREATE TABLE watch_devices(id INTEGER PRIMARY KEY, name TEXT NOT NULL, ip TEXT NOT NULL UNIQUE, kind TEXT NOT NULL,
 hours INTEGER NOT NULL DEFAULT 0, enabled INTEGER NOT NULL DEFAULT 1, created INTEGER NOT NULL, last_seen INTEGER NOT NULL DEFAULT 0, alerted INTEGER NOT NULL DEFAULT 0);
INSERT INTO watch_devices(name,ip,kind,created) VALUES('Tablet','192.168.1.50','child',1)`); err != nil {
		t.Fatal(err)
	}
	db.Close()
	for range 2 { // the second time the column is already there
		st, err := store.Open(path, nil)
		if err != nil {
			t.Fatal(err)
		}
		m := New(st, nil)
		m.Seen([]byte{192, 168, 1, 50}, 0)
		m.Flush()
		l, err := st.WatchDevices()
		if err != nil || len(l) != 1 || l[0].IP != "192.168.1.50" || l[0].Device != 0 || l[0].Off || l[0].LastSeen.IsZero() {
			t.Errorf("%+v %v", l, err)
		}
		st.Close()
	}
}
