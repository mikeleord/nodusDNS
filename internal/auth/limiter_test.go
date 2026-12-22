package auth

import (
	"fmt"
	"testing"
)

// cap: equal to maxEntries (checked in limiter_clock_test.go). Here it is
// written by hand because this file must also compile on the earlier code.
const entryCap = 10000

// Many different addresses do not make the map grow beyond the cap.
func TestLimiterCap(t *testing.T) {
	l := NewLimiter()
	for i := range 3 * entryCap {
		l.Fail(fmt.Sprintf("ip:10.%d.%d.%d", i>>16, i>>8&255, i&255))
		if len(l.fail) > entryCap {
			t.Fatalf("after %d addresses %d entries, entryCap %d", i+1, len(l.fail), entryCap)
		}
	}
}

// Even if they are all blocked, the cap holds.
func TestLimiterCapAllBlocked(t *testing.T) {
	l := NewLimiter()
	for i := range entryCap + 500 {
		k := fmt.Sprintf("ip:b%d", i)
		for range DefaultTries {
			l.Fail(k)
		}
	}
	if len(l.fail) > entryCap {
		t.Fatalf("%d entries, entryCap %d", len(l.fail), entryCap)
	}
}

// A blocked address stays blocked after a wave of new addresses.
func TestLimiterBlockedSurvivesFlood(t *testing.T) {
	l := NewLimiter()
	for range DefaultTries {
		l.Fail("u:admin", "ip:203.0.113.7")
	}
	if l.Wait("ip:203.0.113.7") == 0 || l.Wait("u:admin") == 0 {
		t.Fatal("not blocked after the attempts")
	}
	for i := range 3 * entryCap {
		l.Fail(fmt.Sprintf("ip:198.%d.%d.%d", i>>16, i>>8&255, i&255))
	}
	if l.Wait("ip:203.0.113.7") == 0 {
		t.Error("address unblocked by the flood of new addresses")
	}
	if l.Wait("u:admin") == 0 {
		t.Error("user unblocked by the flood of new addresses")
	}
}
