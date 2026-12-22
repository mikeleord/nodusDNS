package filter

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"nodusdns/internal/cdb"
	"nodusdns/internal/store"
)

func newTest(t *testing.T, lists ...string) (*Manager, *store.Store) {
	t.Helper()
	dir := t.TempDir()
	st, err := store.Open(filepath.Join(dir, "t.db"), nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	m, err := New(st, dir, 0)
	if err != nil {
		t.Fatal(err)
	}
	os.WriteFile(filepath.Join(dir, "services.json"), []byte(`{"blocked_services":[]}`), 0o644)
	for i, l := range lists {
		if err := st.AddSource("", "list", fmt.Sprintf("http://invalid.test/%d", i)); err != nil {
			t.Fatal(err)
		}
		src, _ := st.Sources()
		os.WriteFile(m.listPath(src[i].ID), []byte(l), 0o644)
	}
	return m, st
}

func many(prefix string, n int) string {
	var b strings.Builder
	for i := range n {
		fmt.Fprintf(&b, "%s%d.example\n", prefix, i)
	}
	return b.String()
}

// Duplicates between lists, subdomains covered by another list, reasons.
func TestRebuildOverlap(t *testing.T) {
	m, _ := newTest(t, "a.example\nx.b.example\na.example\n", "b.example\na.example\nc.a.example\n")
	if err := m.Rebuild(false); err != nil {
		t.Fatal(err)
	}
	if s := m.Status(); s.BlockKeys != 2 {
		t.Errorf("status %+v", s)
	}
	for d, want := range map[string]bool{"a.example": true, "b.example": true, "x.b.example": false, "c.a.example": false} {
		if ok, _ := cdb.Lookup(filepath.Join(m.dir, "block.cdb"), d); ok != want {
			t.Errorf("%s in block.cdb: %v", d, ok)
		}
	}
	if r := m.Check("a.example"); len(r.Reasons) != 2 {
		t.Errorf("reasons: %+v", r)
	}
	if r := m.Check("y.x.b.example"); len(r.Reasons) != 2 || !r.Blocked {
		t.Errorf("reasons: %+v", r)
	}
}

// The list that goes over the limit stays out entirely, the others do not.
func TestLimit(t *testing.T) {
	m, st := newTest(t, many("a", 6000), many("b", 9000), many("a", 6000)+many("c", 1000))
	st.SetSetting("list_limit", "10000")
	if err := m.Rebuild(false); err == nil || !strings.Contains(err.Error(), ErrLimit.Error()) {
		t.Fatalf("err=%v", err)
	}
	src, _ := st.Sources()
	if src[0].Error != "" || src[1].Error != ErrLimit.Error() || src[2].Error != "" {
		t.Errorf("errors: %q %q %q", src[0].Error, src[1].Error, src[2].Error)
	}
	if s := m.Status(); s.BlockKeys != 7000 || s.LowMemory {
		t.Errorf("status %+v", s)
	}
	if m.Check("b1.example").Blocked || !m.Check("c1.example").Blocked {
		t.Error("wrong active lists")
	}
	if m.SetLimit(5) == nil {
		t.Error("limit too low accepted")
	}
}

func TestLowMemory(t *testing.T) {
	old := memAvailable
	defer func() { memAvailable = old }()
	m, _ := newTest(t, many("a", 10))
	memAvailable = func() int64 { return 10 << 20 }
	if err := m.Rebuild(false); err == nil || !m.Status().LowMemory {
		t.Fatalf("err=%v %+v", err, m.Status())
	}
	memAvailable = old
	if err := m.Rebuild(false); err != nil || m.Status().LowMemory || m.Status().BlockKeys != 10 {
		t.Fatalf("err=%v %+v", err, m.Status())
	}
}

func TestAutoLimit(t *testing.T) {
	for mb, want := range map[int64]int{64: 500_000, 960: 2_800_000, 7357: 20_000_000} {
		if got := autoLimit(mb << 20); got != want {
			t.Errorf("%d MB: %d", mb, got)
		}
	}
}

// Name and address of a deleted list become free again, and the new list
// does not inherit the cached file of the old one.
func TestReAddSource(t *testing.T) {
	m, st := newTest(t, "old.example\n")
	if err := st.AddSource("Mine", "h", "http://invalid.test/mine"); err != nil {
		t.Fatal(err)
	}
	if err := st.AddSource(" mine"[1:], "h", "http://invalid.test/other"); !errors.Is(err, store.ErrSourceName) {
		t.Errorf("duplicate name: %v", err)
	}
	if err := st.AddSource("Other", "h", "http://invalid.test/mine"); !errors.Is(err, store.ErrSourceURL) {
		t.Errorf("duplicate address: %v", err)
	}
	src, _ := st.Sources()
	old := src[1].ID
	os.WriteFile(m.listPath(old), []byte("mine.example\n"), 0o644)
	if err := st.DeleteSource(old); err != nil {
		t.Fatal(err)
	}
	if err := st.AddSource("Mine", "h", "http://invalid.test/mine"); err != nil {
		t.Fatalf("name not freed: %v", err)
	}
	src, _ = st.Sources()
	if src[1].ID == old {
		t.Error("id reused")
	}
	m.Rebuild(false)
	if exists(m.listPath(old)) {
		t.Error("file of the deleted list still in cache")
	}
	if m.Check("mine.example").Blocked {
		t.Error("the new list uses the domains of the deleted one")
	}
}
