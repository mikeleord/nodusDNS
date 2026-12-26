package stats

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"nodusdns/internal/store"
)

func openDB(t testing.TB, path string) *store.Store {
	t.Helper()
	db, err := store.Open(path, nil)
	if err != nil {
		t.Fatal(err)
	}
	return db
}

func names(cs []Count) string {
	s := ""
	for _, c := range cs {
		s += fmt.Sprintf("%s=%d ", c.Name, c.Count)
	}
	return s
}

// Types always survive a restart, domains only when turned on.
func TestRankingsSurviveRestart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "x.db")
	run := func(domains bool, f func(s *Stats)) {
		db := openDB(t, path)
		defer db.Close()
		d := NewRankDisk(db)
		s := New(10)
		s.Keep(d, domains)
		f(s)
		if err := d.Flush(); err != nil {
			t.Fatal(err)
		}
	}
	want := func(s *Stats, types, top, blocked string) {
		t.Helper()
		x := s.Snapshot(5)
		if a, b, c := names(x.ByType), names(x.TopDomains), names(x.TopBlocked); a != types || b != top || c != blocked {
			t.Fatalf("types %q domains %q blocked %q", a, b, c)
		}
	}
	run(false, func(s *Stats) {
		s.AddQuery("a.example", 1, false)
		s.AddQuery("ads.example", 1, true)
	})
	run(true, func(s *Stats) {
		want(s, "A=1 ", "", "")
		s.AddQuery("a.example", 1, false)
		s.AddQuery("b.example", 28, false)
		s.AddQuery("ads.example", 1, true)
	})
	run(true, func(s *Stats) {
		want(s, "A=2 AAAA=1 ", "a.example=1 b.example=1 ", "ads.example=1 ")
		s.Reclassify("b.example", 28) // saved before, blocked now
		want(s, "A=2 ", "a.example=1 ", "ads.example=1 b.example=1 ")
	})
	run(true, func(s *Stats) {
		want(s, "A=2 ", "a.example=1 ", "ads.example=1 b.example=1 ")
		if err := s.SaveDomains(false); err != nil {
			t.Fatal(err)
		}
		want(s, "A=2 ", "a.example=1 ", "ads.example=1 b.example=1 ") // still in memory
	})
	for _, f := range []string{path, path + "-wal"} {
		if b, _ := os.ReadFile(f); bytes.Contains(b, []byte("ads.example")) {
			t.Errorf("%s still holds the domains", f)
		}
	}
	run(false, func(s *Stats) {
		want(s, "A=2 ", "", "")
		s.AddQuery("c.example", 1, false)
		if err := s.SaveDomains(true); err != nil { // what is in memory is saved
			t.Fatal(err)
		}
	})
	run(true, func(s *Stats) { want(s, "A=3 ", "c.example=1 ", "") })
}

// A day closes at midnight with its first names; after 30 days it goes away.
func TestRankDays(t *testing.T) {
	db := openDB(t, filepath.Join(t.TempDir(), "x.db"))
	defer db.Close()
	now := time.Now().Add(-29 * 24 * time.Hour)
	d := NewRankDisk(db)
	mk := func() *Rank {
		r := NewRank("x", 3, 2)
		r.now = func() time.Time { return now }
		return r
	}
	r := mk()
	d.Attach(r, true)
	for i, n := range []string{"a", "a", "a", "b", "b", "c", "d"} {
		if ok := r.Add(n); ok != (i < 6) {
			t.Fatalf("%s: %v", n, ok) // d: fourth name of the day
		}
	}
	if err := d.Flush(); err != nil {
		t.Fatal(err)
	}
	now = now.Add(24 * time.Hour)
	if !r.Add("d") || names(r.Top(0)) != "a=3 b=2 d=1 " {
		t.Fatal(names(r.Top(0)))
	}
	r.Sub("a") // counted yesterday: nothing to take back today
	if err := d.Flush(); err != nil {
		t.Fatal(err)
	}
	d2, r2 := NewRankDisk(db), mk()
	d2.Attach(r2, true)
	if names(r2.Top(0)) != "a=3 b=2 d=1 " || names(r2.Top(1)) != "a=3 " {
		t.Fatal(names(r2.Top(0)))
	}
	// only one name goes away
	if err := d2.Forget(r2, "a"); err != nil || names(r2.Top(0)) != "b=2 d=1 " {
		t.Fatal(err, names(r2.Top(0)))
	}
	now = now.Add(29 * 24 * time.Hour)
	if names(r2.Top(0)) != "d=1 " {
		t.Fatal(names(r2.Top(0)))
	}
	now = now.Add(24 * time.Hour)
	if len(r2.Top(0)) != 0 {
		t.Fatal(names(r2.Top(0)))
	}
}

// A clock still wrong at start (no battery) does not delete the saved days.
func TestRankWrongClock(t *testing.T) {
	db := openDB(t, filepath.Join(t.TempDir(), "x.db"))
	defer db.Close()
	today := time.Now().Format(dayFmt)
	db.SaveRankings([]store.RankRow{{Day: today, Kind: "x", Name: "a", N: 4}}, nil, "")
	now := time.Unix(1000, 0)
	d, r := NewRankDisk(db), NewRank("x", 10, 10)
	r.now = func() time.Time { return now }
	d.Attach(r, true)
	r.Add("b")
	if names(r.Top(0)) != "b=1 " {
		t.Fatal(names(r.Top(0)))
	}
	now = time.Now()
	r.Add("a")
	if names(r.Top(0)) != "a=5 " {
		t.Fatal(names(r.Top(0)))
	}
	if err := d.Flush(); err != nil {
		t.Fatal(err)
	}
	if rows, _ := db.Rankings(); len(rows) != 1 || rows[0].N != 5 {
		t.Fatalf("%+v", rows)
	}
}

// A failed write is repeated.
func TestRankRetry(t *testing.T) {
	path := filepath.Join(t.TempDir(), "x.db")
	db := openDB(t, path)
	d, r := NewRankDisk(db), NewRank("x", 10, 10)
	d.Attach(r, true)
	r.Add("a")
	db.Close()
	if d.Flush() == nil {
		t.Fatal("want an error")
	}
	db = openDB(t, path)
	defer db.Close()
	d.db = db
	if err := d.Flush(); err != nil {
		t.Fatal(err)
	}
	if rows, _ := db.Rankings(); len(rows) != 1 {
		t.Fatalf("%+v", rows)
	}
}
