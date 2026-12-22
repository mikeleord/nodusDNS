package queryhistory

import (
	"encoding/json"
	"testing"
	"time"

	"nodusdns/internal/pblog"
	"nodusdns/internal/plugins"
)

func TestLive(t *testing.T) {
	l := newLab(t, `{"only_problems":true}`)
	l.reply(l.ask(1, "before.example", "", false), pblog.FromResolver, 0)
	last, rows, end, ok := l.Live()
	if !ok || len(last) != 1 || last[0].Name != "before.example" {
		t.Fatalf("last rows: %v %v", last, ok)
	}
	l.reply(l.ask(1, "after.example", "", false), pblog.FromResolver, 0)
	if e := <-rows; e.Name != "after.example" {
		t.Errorf("live row: %+v", e)
	}
	if got := l.names(Filter{}); len(got) != 0 {
		t.Errorf("only problems, saved %v", got)
	}
	for i := 0; i < 3*maxRecent; i++ {
		l.reply(l.ask(1, "many.example", "", false), pblog.FromResolver, 0)
	}
	l.mu.Lock()
	n := len(l.recent)
	l.mu.Unlock()
	if n > 2*maxRecent {
		t.Errorf("%d rows in memory", n)
	}
	end()
	end() // twice does nothing
	_, rows, _, _ = l.Live()
	l.Stop()
	if _, open := <-rows; open {
		t.Error("turned off, the live view goes on")
	}
	if _, _, _, ok := l.Live(); ok || l.On() || l.recent != nil {
		t.Error("off, but still live")
	}
}

// A round that started before the turning off does not turn it on again.
func TestLateRound(t *testing.T) {
	l := newLab(t, `{}`)
	l.Stop()
	l.Allow(func() bool { return false })
	if _, err := l.Tick(t.Context(), plugins.Input{Config: json.RawMessage(`{}`)}); err != nil || l.On() {
		t.Errorf("on again: %v", err)
	}
}

func TestMergeAndMatch(t *testing.T) {
	l := newLab(t, `{}`)
	for i := 0; i < 5; i++ {
		l.ask(1, "noisy.samsung.example", "list", true)
		l.at = l.at.Add(20 * time.Second)
	}
	l.reply(l.ask(1, "one.example", "", false), pblog.FromResolver, 0, "A 1.2.3.4")
	l.at = l.at.Add(20 * time.Second)
	rs, err := l.Merge(l.Today(), Filter{}, 0, 10)
	if err != nil || len(rs) != 2 || rs[0].N != 5 || rs[0].Name != "noisy.samsung.example" || rs[0].At.Sub(rs[0].First) != 80*time.Second || rs[1].N != 1 || rs[1].Answer != "A 1.2.3.4" {
		t.Fatalf("merged: %+v %v", rs, err)
	}
	if rs, _ = l.Merge(l.Today(), Filter{}, 1, 10); len(rs) != 1 || rs[0].Name != "one.example" {
		t.Errorf("second page: %+v", rs)
	}
	if rs, _ = l.Merge(l.Today().AddDate(0, 0, -1), Filter{}, 0, 10); len(rs) != 0 {
		t.Errorf("another day: %+v", rs)
	}
	// Search and Match give the same result
	yes, one := true, int64(1)
	all, _ := l.Search(Filter{}, 100)
	for _, f := range []Filter{{Contains: "SamSung"}, {Domain: "*.example"}, {Domain: "example"}, {Domain: "one.example"}, {Domain: "*.samsung.example"}, {Blocked: &yes},
		{Problems: true}, {Class: 1}, {Class: 3}, {Type: 28}, {Device: &one}, {Proto: "DoT"}, {Proto: "DoH"}, {RCode: new(uint32)}, {From: l.at.Add(-50 * time.Second)}, {To: l.at.Add(-50 * time.Second)}} {
		rs, err := l.Search(f, 100)
		if err != nil {
			t.Fatal(err)
		}
		n := 0
		for _, r := range all {
			if f.Match(&r.Entry) {
				n++
			}
		}
		if n != len(rs) {
			t.Errorf("%+v: %d in the files, %d live", f, len(rs), n)
		}
	}
}
