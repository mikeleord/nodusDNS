package web

// Logins blocked now, in Settings › Security › Blocked now,
// together with the DNS blocks, with Unblock. Everything lives in the Limiter, in memory.

import (
	"log"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"time"
)

// loginBlock: a login row of "Blocked now".
type loginBlock struct {
	Key    string // Limiter key, needed to unblock it
	Addr   string // address (block by address)
	User   string // user name (block by name or by 2FA codes)
	Reason string // "password", "2fa-code" or "repeat"
	Until  time.Time
}

// Left: minutes left, rounded up.
func (b loginBlock) Left() int { return int(time.Until(b.Until).Minutes()) + 1 }

// loginBlocks: the current login blocks. An address blocked both at
// login and in the API is a single row. The block of the first
// installation code ("setup") does not show: it is short and does not concern a user.
func (a *App) loginBlocks() []loginBlock {
	_, maxWait := a.loginLimits()
	var out []loginBlock
	seen := map[string]bool{}
	for _, b := range a.Limiter.Blocked() {
		lb := loginBlock{Key: b.Key, Until: b.Until, Reason: "password"}
		switch {
		case strings.HasPrefix(b.Key, "ip:"), strings.HasPrefix(b.Key, "api:ip:"):
			k := strings.TrimPrefix(b.Key, "api:")
			if seen[k] {
				continue // the same row, already added with the longest duration
			}
			seen[k] = true
			lb.Key, lb.Addr = k, strings.TrimPrefix(k, "ip:")
			if time.Until(b.Until) > maxWait+time.Minute {
				lb.Reason = "repeat" // longer than the maximum block: long block
			}
		case strings.HasPrefix(b.Key, "u:"):
			lb.User = strings.TrimPrefix(b.Key, "u:")
		case strings.HasPrefix(b.Key, "2fa:"):
			id, err := strconv.ParseInt(strings.TrimPrefix(b.Key, "2fa:"), 10, 64)
			u, ok := a.Store.UserByID(id)
			if err != nil || !ok {
				continue
			}
			lb.User, lb.Reason = u.Username, "2fa-code"
		default:
			continue
		}
		out = append(out, lb)
	}
	return out
}

// loginUnblock: Unblock of a login row. For an address it frees login and
// API and resets the count of blocks in 24 hours; the log line
// never carries the user name.
func (a *App) loginUnblock(w http.ResponseWriter, r *http.Request) {
	key := r.FormValue("key")
	switch {
	case strings.HasPrefix(key, "ip:"):
		host := strings.TrimPrefix(key, "ip:")
		ip, err := netip.ParseAddr(host)
		if err != nil {
			back(w, r, secPath, "Error: invalid address")
			return
		}
		a.Limiter.OK(key, "api:"+key)
		a.repeats.reset(ip.Unmap().WithZone("").String())
		log.Printf("nodusdns: login unblocked ip=%s from the panel", ip.Unmap().WithZone(""))
	case strings.HasPrefix(key, "u:") && len(key) > 2, strings.HasPrefix(key, "2fa:"):
		a.Limiter.OK(key)
		log.Printf("nodusdns: login unblocked user from the panel")
	default:
		back(w, r, secPath, "Error: unknown block")
		return
	}
	back(w, r, secPath, "Unblocked: login is possible again.")
}
