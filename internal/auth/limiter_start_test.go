package auth

import (
	"sync"
	"testing"
)

// Attempts sent together: no more get in than the errors allowed.
func TestLimiterTogether(t *testing.T) {
	l := NewLimiter()
	var wg sync.WaitGroup
	var mu sync.Mutex
	in := 0
	gate := make(chan struct{})
	for range 60 {
		wg.Go(func() {
			<-gate
			done, wait := l.Start("u:admin", "ip:192.0.2.1")
			if wait > 0 {
				return
			}
			mu.Lock()
			in++
			mu.Unlock()
			l.Fail("u:admin", "ip:192.0.2.1")
			done()
		})
	}
	close(gate)
	wg.Wait()
	if in != DefaultTries {
		t.Errorf("%d attempts checked, want %d", in, DefaultTries)
	}
	if len(l.open) != 0 {
		t.Errorf("reservations left: %v", l.open)
	}
	if _, wait := l.Start("u:admin"); wait <= 0 {
		t.Error("not blocked")
	}
	// another key is free, and a right login leaves nothing behind
	done, wait := l.Start("u:other")
	if wait > 0 {
		t.Fatal("other key refused")
	}
	l.OK("u:other")
	done()
	if len(l.open) != 0 || l.fail["u:other"] != nil {
		t.Error("something left")
	}
}
