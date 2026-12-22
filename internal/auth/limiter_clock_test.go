package auth

import (
	"fmt"
	"testing"
	"time"
)

func TestLimiterEntryCap(t *testing.T) {
	if entryCap != maxEntries {
		t.Fatalf("entryCap %d in the tests, maxEntries %d", entryCap, maxEntries)
	}
}

// Expired entries disappear even without other errors (only Wait/OK).
func TestLimiterSweepWithoutFail(t *testing.T) {
	now := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	l := NewLimiter()
	l.now = func() time.Time { return now }
	for i := range 100 {
		l.Fail(fmt.Sprintf("ip:192.0.2.%d", i))
	}
	for range DefaultTries {
		l.Fail("ip:blocked")
	}
	now = now.Add(30 * time.Minute)
	l.Wait("ip:other")
	if len(l.fail) != 101 {
		t.Fatalf("after 30 minutes %d entries, want 101", len(l.fail))
	}
	now = now.Add(31 * time.Minute)
	l.Wait("ip:other")
	if len(l.fail) != 0 {
		t.Fatalf("after an hour %d entries, want 0", len(l.fail))
	}
}

// An expired entry not yet removed starts again from zero, as before.
func TestLimiterStaleRestarts(t *testing.T) {
	now := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	l := NewLimiter()
	l.now = func() time.Time { return now }
	for range DefaultTries - 1 {
		l.Fail("u:x")
	}
	now = now.Add(2 * time.Hour)
	l.swept = now // no cleanup in this call
	l.Fail("u:x")
	if w := l.Wait("u:x"); w != 0 {
		t.Fatalf("blocked for %s: the old failures should have been forgotten", w)
	}
}

// The longest block stays as before (thresholds and durations unchanged).
func TestLimiterUnchanged(t *testing.T) {
	now := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	l := NewLimiter()
	l.now = func() time.Time { return now }
	for i := range DefaultTries + 20 {
		l.Fail("u:y")
		want := time.Duration(0)
		if n := i + 1; n >= DefaultTries {
			want = min(time.Minute<<min(n-DefaultTries, 11), DefaultWait)
		}
		if w := l.Wait("u:y"); w != want {
			t.Fatalf("failure %d: wait %s, want %s", i+1, w, want)
		}
	}
}

// Fail tells which keys are blocked; Hold extends a block.
func TestLimiterBlockedAndHold(t *testing.T) {
	now := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	l := NewLimiter()
	l.now = func() time.Time { return now }
	for i := 1; i < DefaultTries; i++ {
		if b := l.Fail("ip:a", "u:x"); len(b) != 0 {
			t.Fatalf("blocked at attempt %d: %v", i, b)
		}
	}
	if b := l.Fail("ip:a", "u:x"); len(b) != 2 || b[0] != "ip:a" || b[1] != "u:x" {
		t.Fatalf("at attempt %d: %v", DefaultTries, b)
	}
	if w := l.Wait("ip:a"); w != time.Minute {
		t.Errorf("first block %v", w)
	}
	l.Hold("ip:a", 24*time.Hour)
	if w := l.Wait("ip:a"); w != 24*time.Hour {
		t.Errorf("after Hold %v", w)
	}
	l.Hold("ip:a", time.Hour) // does not shorten
	if w := l.Wait("ip:a"); w != 24*time.Hour {
		t.Errorf("Hold shortened: %v", w)
	}
	l.Hold("ip:new", time.Hour)
	if w := l.Wait("ip:new"); w != time.Hour {
		t.Errorf("Hold on a new key: %v", w)
	}
	// an hour after the end of the long block the entry disappears
	now = now.Add(25 * time.Hour)
	l.Wait("ip:other")
	if _, ok := l.fail["ip:a"]; ok {
		t.Error("entry expired an hour ago still present")
	}
}
