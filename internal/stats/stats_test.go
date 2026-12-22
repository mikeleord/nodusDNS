package stats

import (
	"context"
	"testing"
)

func TestStats(t *testing.T) {
	s := New(2)
	s.AddQuery("Example.com.", 1, false)
	s.AddQuery("example.com.", 28, false)
	s.AddQuery("b.org.", 1, false)
	s.AddQuery("c.net.", 1, false) // beyond the limit of 2 domains
	s.AddQuery("ads.doubleclick.net.", 1, true)

	snap := s.Snapshot(10)
	if snap.Total != 4 || snap.Blocked != 1 {
		t.Fatalf("wrong totals: %+v", snap)
	}
	if snap.TopDomains[0].Name != "example.com" || snap.TopDomains[0].Count != 2 {
		t.Fatalf("wrong top: %+v", snap.TopDomains)
	}
	if snap.OverLimit != 1 {
		t.Fatalf("over limit = %d", snap.OverLimit)
	}
	if len(snap.Series) != 48 || snap.Series[47].Total != 5 || snap.Series[47].Blocked != 1 || snap.SeriesMax != 5 {
		t.Fatalf("series: %+v", snap.Series[47])
	}
	if snap.BlockedPct != 20 {
		t.Fatalf("pct = %v", snap.BlockedPct)
	}
}

// After a restart the 24-hour chart starts again from the saved totals and the
// current half hour keeps counting from there.
func TestSlotsSurviveRestart(t *testing.T) {
	a := New(10)
	a.AddQuery("a.example", 1, false)
	a.AddQuery("b.example", 1, true)
	var saved []Point
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	done := make(chan struct{})
	a.PersistDaily(ctx, func(string, int64, int64) error { return nil }, func(p []Point) error { saved = p; return nil }, done)
	<-done
	b := New(10)
	b.Load(saved)
	b.AddQuery("c.example", 1, false)
	var total, blocked uint64
	for _, p := range b.Snapshot(5).Series {
		total, blocked = total+p.Total, blocked+p.Blocked
	}
	if total != 3 || blocked != 1 {
		t.Fatalf("totals %d/%d, want 3/1", total, blocked)
	}
	if all, _ := b.Totals(); all != 1 {
		t.Fatalf("the counters since start must restart: %d", all)
	}
}
