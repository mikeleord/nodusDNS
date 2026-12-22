package store

import (
	"path/filepath"
	"testing"
	"time"
)

func open(t *testing.T, catalog []CatalogEntry) (*Store, string) {
	t.Helper()
	p := filepath.Join(t.TempDir(), "t.db")
	s, err := Open(p, catalog)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s, p
}

func TestCatalogFirstRun(t *testing.T) {
	cat := []CatalogEntry{{Name: "A", URL: "https://a", Default: true}, {Name: "B", URL: "https://b"}}
	s, p := open(t, cat)
	src, _ := s.Sources()
	if len(src) != 2 || !src[0].Enabled || src[1].Enabled || !src[0].Builtin {
		t.Fatalf("first installation: %+v", src)
	}
	// the user turns A off; reopening (update) it must not be turned back on
	s.SetSourceEnabled(src[0].ID, false)
	s.Close()
	cat[0].Name = "New A"
	s2, err := Open(p, cat)
	if err != nil {
		t.Fatal(err)
	}
	defer s2.Close()
	src, _ = s2.Sources()
	if src[0].Enabled || src[0].Name != "New A" {
		t.Errorf("after the update: %+v", src[0])
	}
}

func TestCustomAndSettings(t *testing.T) {
	s, _ := open(t, nil)
	if v := s.Setting("x", "def"); v != "def" {
		t.Errorf("default: %q", v)
	}
	s.SetSetting("x", "1")
	s.SetSetting("x", "2")
	if v := s.Setting("x", "def"); v != "2" {
		t.Errorf("setting: %q", v)
	}
	s.AddCustom("b.it", "block")
	s.AddCustom("a.it", "block")
	s.AddCustom("ok.it", "allow")
	s.AddCustom("a.it", "block") // duplicate: ignored or refused, never duplicated
	bl, _ := s.Custom("block")
	al, _ := s.Custom("allow")
	if len(bl) != 2 || len(al) != 1 {
		t.Errorf("exceptions: %v %v", bl, al)
	}
	s.DeleteCustom("a.it", "block")
	if bl, _ = s.Custom("block"); len(bl) != 1 || bl[0] != "b.it" {
		t.Errorf("after the deletion: %v", bl)
	}
	s.SetServices([]string{"tiktok", "facebook"})
	en, _ := s.EnabledServices()
	if !en["tiktok"] || !en["facebook"] || len(en) != 2 {
		t.Errorf("services: %v", en)
	}
	s.SetServices(nil)
	if en, _ = s.EnabledServices(); len(en) != 0 {
		t.Errorf("services off: %v", en)
	}
}

func TestZones(t *testing.T) {
	s, _ := open(t, nil)
	if err := s.AddZone("home.lan", 300); err != nil {
		t.Fatal(err)
	}
	if s.AddZone("home.lan", 300) == nil {
		t.Error("duplicate zone accepted")
	}
	z, _ := s.Zone("home.lan")
	today := int64(time.Now().Year()*10000+int(time.Now().Month())*100+time.Now().Day()) * 100
	if z.Serial != today+1 {
		t.Errorf("initial serial %d", z.Serial)
	}
	id, err := s.SaveZoneRecord(ZoneRecord{Zone: "home.lan", Host: "nas", Type: "A", Value: "10.0.0.2"})
	if err != nil || id == 0 {
		t.Fatal(err)
	}
	if _, err := s.SaveZoneRecord(ZoneRecord{Zone: "home.lan", Host: "nas", Type: "A", Value: "10.0.0.2"}); err == nil {
		t.Error("duplicate record accepted")
	}
	s.SaveZoneRecord(ZoneRecord{ID: id, Zone: "home.lan", Host: "nas", Type: "A", Value: "10.0.0.3", TTL: 60})
	r, _ := s.ZoneRecord(id)
	if r.Value != "10.0.0.3" || r.TTL != 60 {
		t.Errorf("change: %+v", r)
	}
	// a change with the wrong zone does not touch the record
	s.SaveZoneRecord(ZoneRecord{ID: id, Zone: "other.lan", Host: "x", Type: "A", Value: "1.1.1.1"})
	if r, _ = s.ZoneRecord(id); r.Host != "nas" {
		t.Errorf("changed by another zone: %+v", r)
	}
	s.SetZoneRecordDisabled(id, true)
	if r, _ = s.ZoneRecord(id); !r.Disabled {
		t.Error("disabling")
	}
	z2, _ := s.Zone("home.lan")
	if z2.Serial <= z.Serial+2 {
		t.Errorf("the serial must grow at every change: %d → %d", z.Serial, z2.Serial)
	}
	zs, _ := s.Zones()
	if len(zs) != 1 || zs[0].Records != 1 {
		t.Errorf("zone: %+v", zs)
	}
	s.DeleteZone("home.lan")
	if recs, _ := s.ZoneRecords(""); len(recs) != 0 {
		t.Errorf("the records remain after removing the zone: %+v", recs)
	}
}

func TestNextSerial(t *testing.T) {
	today := int64(time.Now().Year()*10000+int(time.Now().Month())*100+time.Now().Day()) * 100
	if nextSerial(2020010105) != today+1 {
		t.Error("old serial: it restarts from today")
	}
	if nextSerial(today+7) != today+8 {
		t.Error("same day: +1")
	}
	if nextSerial(today+500) != today+501 {
		t.Error("serial in the future: it must only grow")
	}
}

func TestDailyAndSnapshot(t *testing.T) {
	s, _ := open(t, nil)
	s.AddDaily("2026-12-01", 10, 1)
	s.AddDaily("2026-12-01", 5, 2)
	s.AddDaily("2026-12-02", 7, 0)
	d, err := s.Daily(30)
	if err != nil || len(d) != 2 || d[0].Day != "2026-12-01" || d[0].Queries != 15 || d[0].Blocked != 3 {
		t.Fatalf("days: %+v %v", d, err)
	}
	if d, _ = s.Daily(1); len(d) != 1 || d[0].Day != "2026-12-02" {
		t.Errorf("last day: %+v", d)
	}
	s.AddDaily("2000-01-01", 1, 0)
	s.PruneDaily(400)
	if d, _ = s.Daily(1000); len(d) != 2 {
		t.Errorf("after the cleanup: %+v", d)
	}
	snap := filepath.Join(t.TempDir(), "copy.db")
	if err := s.Snapshot(snap); err != nil {
		t.Fatal(err)
	}
	if err := CheckFile(snap); err != nil {
		t.Fatal(err)
	}
	if CheckFile(filepath.Join(t.TempDir(), "none.db")) == nil {
		t.Error("non-existent file accepted")
	}
}
