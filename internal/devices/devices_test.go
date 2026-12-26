package devices

import (
	"context"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"nodusdns/internal/cdb"
	"nodusdns/internal/filter"
	"nodusdns/internal/notify"
	"nodusdns/internal/stats"
	"nodusdns/internal/store"
)

func newManager(t *testing.T) (*Manager, string) {
	dir := t.TempDir()
	st, err := store.Open(filepath.Join(dir, "x.db"), nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	return New(st, dir, func() []filter.Service {
		return []filter.Service{{ID: "tiktok", Domains: []string{"tiktok.com"}}, {ID: "steam", Domains: []string{"steam.com"}}}
	}, nil), dir
}

func TestNewIdent(t *testing.T) {
	re := regexp.MustCompile(`^phone-of-nicolo-[a-z2-9]{8}$`)
	a, b := NewIdent("Phone of Nicolò!"), NewIdent("Phone of Nicolò!")
	if !re.MatchString(a) || a == b {
		t.Fatalf("%q %q", a, b)
	}
	for _, n := range []string{"", "???", strings.Repeat("long ", 20), "-x-"} {
		if id := NewIdent(n); !regexp.MustCompile(`^[a-z0-9][a-z0-9-]{8,50}$`).MatchString(id) || len(id) > 63 {
			t.Errorf("%q -> %q", n, id)
		}
	}
}

func TestActive(t *testing.T) {
	var mon store.Slot
	mon.Days[0] = true
	at := func(s string) time.Time {
		x, err := time.Parse("2006-01-02 15:04", s)
		if err != nil {
			t.Fatal(err)
		}
		return x
	}
	for _, c := range []struct {
		from, to int
		at       string
		want     bool
	}{ // 14/12/2026 is a Monday
		{21*60 + 30, 7 * 60, "2026-12-14 21:29", false},
		{21*60 + 30, 7 * 60, "2026-12-14 21:30", true},
		{21*60 + 30, 7 * 60, "2026-12-15 06:59", true},
		{21*60 + 30, 7 * 60, "2026-12-15 07:00", false},
		{21*60 + 30, 7 * 60, "2026-12-14 03:00", false}, // not Sunday night
		{8 * 60, 13 * 60, "2026-12-14 08:00", true},
		{8 * 60, 13 * 60, "2026-12-14 13:00", false},
		{8 * 60, 13 * 60, "2026-12-15 09:00", false},
	} {
		mon.From, mon.To = c.from, c.to
		if got := Active(mon, at(c.at)); got != c.want {
			t.Errorf("%d-%d at %s: %v", c.from, c.to, c.at, got)
		}
	}
}

func TestApply(t *testing.T) {
	m, dir := newManager(t)
	m.St.SetSetting("profile_tz", "Europe/Rome")
	m.Now = func() time.Time { return time.Date(2026, 12, 14, 21, 0, 0, 0, time.UTC) } // 22:00 in Rome
	all := [7]bool{true, true, true, true, true, true, true}
	pid, _ := m.St.SaveProfile(store.Profile{Name: "Kids", Rules: store.ProfileRules{Services: []string{"tiktok"},
		Timed: []string{"steam"}, Block: []string{"bad.example"}, Slots: []store.Slot{{Days: all, From: 22 * 60, To: 7 * 60, All: true}}}})
	lid, _ := m.St.SaveLabel(store.Label{Name: "DMZ", Nets: "10.9.0.0/24"})
	m.St.SaveDevice(store.Device{Name: "Tablet", Ident: "tablet-aaaaaaaa", Nets: "192.168.1.5/32", Label: lid, Profile: pid, Enabled: true})
	m.St.SaveDevice(store.Device{Name: "Router", Ident: "router-bbbbbbbb", Label: store.LabelHome, Enabled: true})
	m.St.SaveDevice(store.Device{Name: "Disabled", Ident: "disabled-cccccccc"})
	if err := m.Apply(); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(filepath.Join(dir, "devices.txt"))
	for _, w := range []string{"\np 1 base=1 safe=0 time=2\n", "\nd 1 tablet-aaaaaaaa 0 1\nn 192.168.1.5/32 1\n",
		"\nd 2 router-bbbbbbbb 1 0\n", "\nv 10.9.0.0/24 0\n", "\nv 192.168.0.0/16 1\n"} {
		if !strings.Contains(string(b), w) {
			t.Errorf("missing %q in:\n%s", w, b)
		}
	}
	if strings.Contains(string(b), "disabled") {
		t.Error("a device that is off must not be written")
	}
	for d, want := range map[string]bool{"tiktok.com": true, "bad.example": true, "steam.com": false} {
		if got, _ := cdb.Lookup(filepath.Join(dir, "profiles", "1-block.cdb"), d); got != want {
			t.Errorf("%s: %v", d, got)
		}
	}
	// no allowed service: no "f" line
	if strings.Contains(string(b), "\nf ") {
		t.Errorf("f line without allowed services:\n%s", b)
	}
	p, _ := m.St.Profile(pid)
	p.Rules.Permit = []string{"steam"}
	m.St.SaveProfile(p)
	if err := m.Apply(); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(filepath.Join(dir, "devices.txt")); !strings.Contains(string(b), "\nf 1\n") {
		t.Errorf("missing f line:\n%s", b)
	}
	for d, want := range map[string]bool{"steam.com": true, "tiktok.com": false} {
		if got, _ := cdb.Lookup(filepath.Join(dir, "profiles", "1-permit.cdb"), d); got != want {
			t.Errorf("permissions, %s: %v", d, got)
		}
	}
	// catalogue not loaded: the previous file stays
	m2 := New(m.St, dir, func() []filter.Service { return nil }, nil)
	m2.Apply()
	if ok, _ := cdb.Lookup(filepath.Join(dir, "profiles", "1-block.cdb"), "tiktok.com"); !ok {
		t.Error("blocks lost at start")
	}
	// label removed, the device does not get the internal values
	m.St.DeleteLabel(lid)
	if d, _ := m.St.Device(1); d.Label != store.LabelGuest {
		t.Errorf("label %d", d.Label)
	}
	if m.St.DeleteLabel(store.LabelHome) == nil {
		t.Error("Home cannot be removed")
	}
}

func TestClients(t *testing.T) {
	m, _ := newManager(t)
	m.St.SetSetting("clients_max", "2")
	now := time.Now()
	c := m.Clients
	c.Seen([]byte{127, 0, 0, 1}, 0, now) // the server itself does not count
	for i := byte(1); i <= 3; i++ {
		c.Seen([]byte{10, 0, 0, i}, 0, now)
		c.Seen([]byte{10, 0, 0, i}, 0, now)
	}
	c.Seen([]byte{1, 2, 3, 4}, 7, now)
	c.Seen([]byte{5, 6, 7, 8}, 7, now) // same device, another IP
	if a, u := c.Count(now); a != 4 || u != 3 {
		t.Fatalf("%d clients, %d unknown", a, u)
	}
	if c.Top(5) != nil {
		t.Error("ranking off")
	}
	if d := c.Detected(now, 10); len(d) != 3 || d[0].IP != "10.0.0.1" {
		t.Errorf("detected: %+v", d)
	}
	if m.Check(t.Context()) == "" || m.Check(t.Context()) != "" {
		t.Error("want only one alert")
	}
	c.SetKeep(true, true)
	c.Seen([]byte{10, 0, 0, 1}, 0, now)
	if top := c.Top(5); len(top) != 1 || top[0].Name != "10.0.0.1" || top[0].Known {
		t.Errorf("%+v", top)
	}
	// one becomes a device: the others stay among the detected
	m.St.SaveDevice(store.Device{Name: "One", Ident: "one-aaaaaaaa", Nets: "10.0.0.1/32", Enabled: true})
	m.Changed()
	if d := c.Detected(now, 10); len(d) != 2 {
		t.Errorf("after adding: %+v", d)
	}
	c.SetKeep(false, false)
	if c.Detected(now, 10) != nil {
		t.Error("list off: no address")
	}
	m.Changed() // without addresses everything is counted again from scratch
	if a, u := c.Count(now); a != 1 || u != 0 {
		t.Fatalf("after the reset: %d %d", a, u)
	}
	if a, _ := c.Count(now.Add(25 * time.Hour)); a != 0 {
		t.Errorf("after 25 hours: %d", a)
	}
}

// The totals of the devices in the list survive a restart, the unrecognised
// clients and any address do not.
func TestClientsRestart(t *testing.T) {
	m, _ := newManager(t)
	now := time.Now()
	start := func() (*Clients, *stats.RankDisk) {
		c, d := NewClients(), stats.NewRankDisk(m.St)
		c.SetKeep(true, m.TopOn())
		c.Keep(d)
		return c, d
	}
	m.St.SetSetting("clients_top", "1")
	c, d := start()
	for range 3 {
		c.Seen([]byte{1, 2, 3, 4}, 7, now)
	}
	c.Seen([]byte{1, 2, 3, 4}, 8, now)
	c.Seen([]byte{10, 0, 0, 1}, 0, now)
	if err := d.Flush(); err != nil {
		t.Fatal(err)
	}
	if rows, _ := m.St.Rankings(); len(rows) != 2 || rows[0].Name != "7" || rows[0].N != 3 {
		t.Fatalf("on disk: %+v", rows)
	}
	c, d = start()
	// silent for more than 24 hours: it leaves the count, not the ranking
	if a, _ := c.Count(now); a != 0 {
		t.Errorf("%d clients", a)
	}
	if top := c.Top(5); len(top) != 2 || top[0].Dev != 7 || top[0].Count != 3 || !top[0].Known {
		t.Fatalf("%+v", top)
	}
	// deleted: whoever gets the same number starts from zero
	if err := c.ForgetDevice(7); err != nil {
		t.Fatal(err)
	}
	if top := c.Top(5); len(top) != 1 || top[0].Dev != 8 {
		t.Fatalf("%+v", top)
	}
	// ranking off: nothing is left
	if err := c.SetKeep(true, false); err != nil {
		t.Fatal(err)
	}
	d.Flush()
	if rows, _ := m.St.Rankings(); len(rows) != 0 || c.Top(5) != nil {
		t.Fatalf("%+v", rows)
	}
}

func TestMAC(t *testing.T) {
	m, dir := newManager(t)
	now := time.Now()
	old := readNeighbors
	t.Cleanup(func() { readNeighbors = old })
	tab := map[netip.Addr]string{}
	readNeighbors = func() (map[netip.Addr]string, error) { return tab, nil }
	m.RunDir = t.TempDir()
	c := m.Clients
	v4, v6 := netip.MustParseAddr("192.168.1.50"), netip.MustParseAddr("fd00::50")
	// same phone, two addresses: counted twice until the MAC is there
	c.Seen(v4.AsSlice(), 0, now)
	c.Seen(v6.AsSlice(), 0, now)
	if a, _ := c.Count(now); a != 2 {
		t.Fatalf("%d", a)
	}
	tab[v4], tab[v6] = "a6:83:e7:12:34:56", "a6:83:e7:12:34:56"
	c.refreshNeighbors(now)
	c.Seen(v4.AsSlice(), 0, now)
	d := c.Detected(now, 10)
	if len(d) != 1 || d[0].MAC != "a6:83:e7:12:34:56" || !d[0].Private || d[0].IP != "192.168.1.50" || len(d[0].Others) != 1 {
		t.Fatalf("%+v", d)
	}
	m.St.SaveDevice(store.Device{Name: "Son", Ident: "son-aaaaaaaa", MAC: "a6:83:e7:12:34:56", Enabled: true})
	m.Changed()
	if len(c.Detected(now, 10)) != 0 {
		t.Error("added by MAC, no longer among the detected ones")
	}
	has := func(s string) bool {
		b, _ := os.ReadFile(filepath.Join(m.RunDir, neighFile))
		return strings.Contains("\n"+string(b), s)
	}
	if b, _ := os.ReadFile(filepath.Join(dir, "devices.txt")); strings.Contains(string(b), "192.168.1.50") || !strings.Contains(string(b), "\nr "+m.RunDir) {
		t.Errorf("address on disk or reference missing:\n%s", b)
	}
	if !has("\nn 192.168.1.50/32 1\nn fd00::50/128 1\n") {
		t.Error("MAC addresses not written")
	}
	// changes IP; the old one moves to someone else
	tab = map[netip.Addr]string{v4: "a4:00:00:00:00:01", netip.MustParseAddr("192.168.1.77"): "a6:83:e7:12:34:56"}
	c.refreshNeighbors(now)
	m.Apply()
	if has("n 192.168.1.50/32") || !has("\nn 192.168.1.77/32 1\n") {
		t.Error("IP change not followed")
	}
}

func TestParseMACs(t *testing.T) {
	if v, err := ParseMACs("A4-83-E7-12-34-56, a4:83:e7:12:34:56 00:11:22:33:44:55"); err != nil || len(v) != 2 || v[1] != "a4:83:e7:12:34:56" {
		t.Error(v, err)
	}
	for _, s := range []string{"x", "ff:ff:ff:ff:ff:ff", "00:00:00:00:00:00", "00:11:22:33:44"} {
		if _, err := ParseMACs(s); err == nil {
			t.Error(s)
		}
	}
}

// the real kernel table can be read and holds only sensible entries
func TestReadNeighbors(t *testing.T) {
	n, err := readNeighbors()
	if err != nil {
		t.Skip(err)
	}
	t.Logf("%d neighbors", len(n))
	for a, mac := range n {
		if _, err := ParseMACs(mac); err != nil || !a.IsValid() {
			t.Error(a, mac)
		}
	}
}

// The same device from many addresses: one alert, only once a day.
func TestIDAddrs(t *testing.T) {
	m, _ := newManager(t)
	var sent []string
	m.Send = func(_ context.Context, kind, text string) error {
		if kind != notify.SharedID {
			t.Errorf("type %q", kind)
		}
		sent = append(sent, text)
		return nil
	}
	now := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	m.Now = func() time.Time { return now }
	if m.IDAddrsMax() != DefaultIDAddrsMax {
		t.Fatalf("default threshold %d", m.IDAddrsMax())
	}
	c := m.Clients
	for i := byte(1); i <= 4; i++ {
		c.Seen([]byte{203, 0, 113, i}, 7, now)
	}
	// same /64 network: counts only once; the server itself does not count
	c.Seen(netip.MustParseAddr("2001:db8:1:2::1").AsSlice(), 7, now)
	c.Seen(netip.MustParseAddr("2001:db8:1:2::99").AsSlice(), 7, now)
	c.Seen([]byte{127, 0, 0, 1}, 7, now)
	c.Seen([]byte{198, 51, 100, 1}, 8, now) // another device
	if got := c.IDAddrs(now); got[7] != 5 || got[8] != 1 {
		t.Fatalf("addresses: %v", got)
	}
	if texts := m.CheckIDs(t.Context()); len(texts) != 1 || !strings.Contains(texts[0], "from 5 different addresses") {
		t.Fatalf("alerts: %q", texts)
	}
	now = now.Add(time.Hour)
	c.Seen([]byte{203, 0, 113, 50}, 7, now)
	if len(m.CheckIDs(t.Context())) != 0 {
		t.Error("second alert on the same day")
	}
	// after 25 hours the old fingerprints disappear
	now = now.Add(25 * time.Hour)
	if got := c.IDAddrs(now); len(got) != 0 {
		t.Errorf("old fingerprints left: %v", got)
	}
	if m.SetIDAddrsMax(101) == nil || m.SetIDAddrsMax(0) != nil {
		t.Error("threshold")
	}
	for i := byte(1); i <= 10; i++ {
		c.Seen([]byte{203, 0, 113, i}, 7, now)
	}
	if len(m.CheckIDs(t.Context())) != 0 || len(sent) != 1 {
		t.Errorf("alert with the threshold off: %d", len(sent))
	}
}
