package querylog

import (
	"fmt"
	"testing"
	"time"
)

func TestLog(t *testing.T) {
	now := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
	l := New()
	l.Now = func() time.Time { return now }
	all := func(Entry) bool { return true }
	ip := []byte{10, 0, 0, 1}

	l.Add(ip, 0, "disabled.example.", 1, "DNS", false)
	if s := l.State(); s.On || s.Rows != 0 {
		t.Fatalf("by default it must be off and empty: %+v", s)
	}

	l.Start(5 * time.Minute)
	l.Add(ip, 0, "One.Example.", 1, "DNS", false)
	l.Add(ip, 7, "two.example.", 28, "DoH", true)
	l.Add(ip, 0, "one.example.", 1, "DNS", false)
	l.Blocked([]byte{10, 0, 0, 2}, "one.example.", 1) // another client
	l.Blocked(ip, "one.example.", 1)
	g := l.List(10, all)
	if len(g) != 3 || g[0].Name != "one.example" || !g[0].Blocked || g[1].Device != 7 || g[2].Blocked {
		t.Fatalf("%+v", g)
	}

	// the ring keeps the last Max, in order
	for i := range Max + 10 {
		l.Add(ip, 0, fmt.Sprint(i), 1, "DNS", false)
	}
	if g = l.List(Max*2, all); len(g) != Max || g[0].Name != fmt.Sprint(Max+9) || g[Max-1].Name != "10" {
		t.Fatalf("%d rows, %s … %s", len(g), g[0].Name, g[len(g)-1].Name)
	}

	// expired: it no longer records, the lines stay an hour and then disappear
	now = now.Add(5 * time.Minute)
	l.Add(ip, 0, "late.example", 1, "DNS", false)
	if s := l.State(); s.On || s.Rows != Max || l.List(1, all)[0].Name == "late.example" {
		t.Fatalf("after expiry: %+v", s)
	}
	now = now.Add(Keep)
	if s := l.State(); s.Rows != 0 || l.rows != nil {
		t.Fatalf("rows left: %+v", s)
	}

	l.Start(time.Hour)
	l.Add(ip, 0, "x", 1, "DNS", false)
	l.Stop()
	if s := l.State(); s.On || s.Rows != 1 || !s.Wipe.Equal(now.Add(Keep)) {
		t.Fatalf("stopped: %+v", s)
	}
	l.Clear()
	if s := l.State(); s.On || s.Rows != 0 {
		t.Fatalf("cleared: %+v", s)
	}
}
