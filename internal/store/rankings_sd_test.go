package store

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

// After the daily trim the dropped domain names must not stay readable in the file.
func TestRankingsSecureDelete(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "nodusdns.db")
	s, err := Open(p, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	var rows []RankRow
	for i := range 5000 {
		rows = append(rows, RankRow{"2026-12-01", RankDomain, fmt.Sprintf("secretdom-%d.example", i), 1})
	}
	if err := s.SaveRankings(rows, nil, "2026-11-01"); err != nil {
		t.Fatal(err)
	}
	// midnight: the finished day is rewritten keeping only the first names
	if err := s.SaveRankings(rows[:100], []RankDay{{"2026-12-01", RankDomain}}, "2026-11-01"); err != nil {
		t.Fatal(err)
	}
	count := func() int {
		s.db.Exec(`PRAGMA wal_checkpoint(TRUNCATE)`)
		b, _ := os.ReadFile(p)
		w, _ := os.ReadFile(p + "-wal")
		return bytes.Count(b, []byte("secretdom-")) + bytes.Count(w, []byte("secretdom-"))
	}
	// 100 names are still legitimately there; the other ~4900 must be gone
	if n := count(); n > 100 {
		t.Errorf("after the trim %d occurrences of the dropped names in the file, want <=100", n)
	}
	if err := s.DeleteRanking(RankDomain, ""); err != nil {
		t.Fatal(err)
	}
	if n := count(); n != 0 {
		t.Errorf("after turning off %d occurrences in the file, want 0", n)
	}
}
