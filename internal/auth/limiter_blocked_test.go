package auth

import (
	"testing"
	"time"
)

// Blocked lists only the keys blocked now, the longest first; OK frees them.
func TestLimiterBlocked(t *testing.T) {
	l := NewLimiter()
	for range DefaultTries {
		l.Fail("ip:198.51.100.1", "u:admin")
	}
	l.Fail("ip:198.51.100.2") // a single error: not blocked
	l.Hold("ip:198.51.100.3", 24*time.Hour)
	b := l.Blocked()
	if len(b) != 3 || b[0].Key != "ip:198.51.100.3" || b[1].Key != "ip:198.51.100.1" || b[2].Key != "u:admin" {
		t.Fatalf("blocked: %+v", b)
	}
	l.OK("ip:198.51.100.3")
	if b := l.Blocked(); len(b) != 2 || l.Wait("ip:198.51.100.3") != 0 {
		t.Errorf("after OK: %+v", b)
	}
}
