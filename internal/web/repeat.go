package web

// Second level for panel logins: when the same address
// is blocked several times in 24 hours. With CrowdSec on the log line
// "login blocked ... repeat=1 crowdsec=1" is read by CrowdSec, which bans it
// on all ports; with CrowdSec off nodusDNS blocks it by itself for long.
// The counts live only in memory, with a cap.

import (
	"log"
	"net/http"
	"strconv"
	"sync"
	"time"
)

const (
	repeatsWindow = 24 * time.Hour
	repeatsMax    = 10000 // addresses kept at most

	LoginRepeatDefault = 3  // at the 3rd block in 24 hours
	LoginLongDefault   = 24 // hours of long block without CrowdSec
)

// repeats: for each address, when it was blocked in the last 24 hours.
type repeats struct {
	mu sync.Mutex
	at map[string][]time.Time
}

// add counts a block and returns how many in 24 hours, this one included.
func (r *repeats) add(ip string, now time.Time) int {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.at == nil {
		r.at = map[string][]time.Time{}
	}
	keep := func(ts []time.Time) []time.Time {
		out := ts[:0]
		for _, t := range ts {
			if now.Sub(t) < repeatsWindow {
				out = append(out, t)
			}
		}
		return out
	}
	if _, ok := r.at[ip]; !ok && len(r.at) >= repeatsMax {
		for k, ts := range r.at {
			if ts = keep(ts); len(ts) == 0 {
				delete(r.at, k)
			} else {
				r.at[k] = ts
			}
		}
		if len(r.at) >= repeatsMax {
			return 1 // full: counted as a first block
		}
	}
	ts := append(keep(r.at[ip]), now)
	if len(ts) > 20 {
		ts = ts[len(ts)-20:]
	}
	r.at[ip] = ts
	return len(ts)
}

// reset forgets the blocks of an address (after Unblock).
func (r *repeats) reset(ip string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	delete(r.at, ip)
}

// loginRepeat: at which block in 24 hours the second level starts
// (0 = never) and how long the long block lasts without CrowdSec.
func (a *App) loginRepeat() (int, time.Duration) {
	n, h := LoginRepeatDefault, LoginLongDefault
	if v, err := strconv.Atoi(a.Store.Setting("login_repeat", "")); err == nil && (v == 0 || v >= 2 && v <= 20) {
		n = v
	}
	if v, err := strconv.Atoi(a.Store.Setting("login_long", "")); err == nil && v >= 1 && v <= 720 {
		h = v
	}
	return n, time.Duration(h) * time.Hour
}

func flag(b bool) string {
	if b {
		return "1"
	}
	return "0"
}

// loginFailed: a wrong login. It counts the error, writes the
// "login failed" line and, if the address gets blocked, the "login blocked" one.
func (a *App) loginFailed(r *http.Request, keys []string, why string) {
	blocked := a.Limiter.Fail(keys...)
	logFail(r, why)
	ck := clientKey(r)
	for _, k := range blocked {
		if k == ck || k == "api:"+ck {
			a.loginBlocked(r, k)
			return
		}
	}
}

// loginBlocked: the address of r has just been blocked (key key).
//
//	nodusdns: login blocked ip=<IP> duration=<seconds> count=<blocks in 24 h>
//	  repeat=<0|1> crowdsec=<0|1>
func (a *App) loginBlocked(r *http.Request, key string) {
	ip := clientIP(r)
	n := a.repeats.add(ip, time.Now())
	every, long := a.loginRepeat()
	rep := every > 0 && n >= every && (a.Filter == nil || !a.Filter.IsOwn(ip))
	cs := a.CrowdSec != nil && a.CrowdSec.On()
	if rep && !cs {
		a.Limiter.Hold(key, long)
	}
	log.Printf("nodusdns: login blocked ip=%s duration=%d count=%d repeat=%s crowdsec=%s",
		ip, int(a.Limiter.Wait(key).Round(time.Second).Seconds()), n, flag(rep), flag(cs))
}
