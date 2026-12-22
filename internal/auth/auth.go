// Package auth: passwords (argon2id), cookie sessions, brake on login
// attempts and code for the first setup.
package auth

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"golang.org/x/crypto/argon2"
)

// argon2id parameters (OWASP recommendation: 19 MiB, 2 passes).
const (
	argTime    = 2
	argMemory  = 19 * 1024
	argThreads = 1
	argKeyLen  = 32
)

// slots: how many passwords are computed at the same time (19 MiB each), the
// others wait: many logins together must not fill the memory.
var slots = make(chan struct{}, 4)

func argon(pw string, salt []byte, t, m uint32, th uint8, n uint32) []byte {
	slots <- struct{}{}
	defer func() { <-slots }()
	return argon2.IDKey([]byte(pw), salt, t, m, th, n)
}

// Hash returns the password in the format $argon2id$v=19$m=…,t=…,p=…$salt$hash.
func Hash(pw string) (string, error) {
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	k := argon(pw, salt, argTime, argMemory, argThreads, argKeyLen)
	b := base64.RawStdEncoding
	return fmt.Sprintf("$argon2id$v=19$m=%d,t=%d,p=%d$%s$%s", argMemory, argTime, argThreads, b.EncodeToString(salt), b.EncodeToString(k)), nil
}

// Check compares in constant time.
func Check(hash, pw string) bool {
	p := strings.Split(hash, "$")
	if len(p) != 6 || p[1] != "argon2id" {
		return false
	}
	var m, t uint32
	var th uint8
	if _, err := fmt.Sscanf(p[3], "m=%d,t=%d,p=%d", &m, &t, &th); err != nil || m == 0 || t == 0 || th == 0 {
		return false
	}
	b := base64.RawStdEncoding
	salt, err1 := b.DecodeString(p[4])
	want, err2 := b.DecodeString(p[5])
	if err1 != nil || err2 != nil || len(want) == 0 {
		return false
	}
	got := argon(pw, salt, t, m, th, uint32(len(want)))
	return subtle.ConstantTimeCompare(got, want) == 1
}

// dummy: so the timing does not reveal whether a user exists.
var dummy, _ = Hash("no-such-user")

func CheckDummy(pw string) { Check(dummy, pw) }

// CheckPassword: minimum rules for a new password.
func CheckPassword(pw, username string) error {
	n := utf8.RuneCountInString(pw)
	switch {
	case n < 10:
		return errors.New("the password must be at least 10 characters long")
	case n > 200:
		return errors.New("password too long")
	case strings.EqualFold(pw, username):
		return errors.New("the password cannot be the same as the username")
	}
	for _, bad := range []string{"password", "1234567890", "qwertyuiop", "nodusdns"} {
		if strings.Contains(strings.ToLower(pw), bad) {
			return errors.New("password too easy to guess")
		}
	}
	return nil
}

// CheckUsername: letters, digits, dot, dash, underscore, @.
func CheckUsername(u string) error {
	if len(u) < 2 || len(u) > 64 {
		return errors.New("the username must be 2 to 64 characters long")
	}
	for _, r := range u {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || strings.ContainsRune(".-_@", r)) {
			return errors.New("use only letters, numbers and . - _ @ in the username")
		}
	}
	return nil
}

// NewToken: random session token and its hash (only the hash goes into the database).
func NewToken() (token, hash string, err error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", "", err
	}
	token = base64.RawURLEncoding.EncodeToString(b)
	return token, TokenHash(token), nil
}

func TokenHash(token string) string {
	h := sha256.Sum256([]byte(token))
	return hex.EncodeToString(h[:])
}

// SetupCode: code to create the first administrator, written in the service
// log (journalctl): whoever is only on the home network does not see it.
func SetupCode() string {
	b := make([]byte, 6)
	rand.Read(b)
	s := strings.ToUpper(base64.RawStdEncoding.EncodeToString(b))
	s = strings.NewReplacer("+", "X", "/", "Y", "0", "8", "O", "9", "I", "7", "L", "6").Replace(s)
	return s[:4] + "-" + s[4:8]
}

// Limiter slows down wrong attempts per user name and per address
// (in memory only, forgotten after an hour). There are at most
// maxEntries entries: from the Internet each new address is one more entry.
type Limiter struct {
	mu    sync.Mutex
	fail  map[string]*attempts
	open  map[string]int   // attempts being checked now (Start)
	swept time.Time        // last cleanup of expired entries
	now   func() time.Time // clock, for tests (nil = time.Now)
	// Limits: errors before the block and maximum block (nil = defaults)
	Limits func() (tries int, maxWait time.Duration)
}

// Default limits.
const (
	DefaultTries = 5
	DefaultWait  = 30 * time.Minute
)

// Cap and cleanup of the entries.
const (
	maxEntries  = 10000            // entries at most (about 1-2 MB)
	forgetAfter = time.Hour        // no errors for an hour and not blocked: forgotten
	sweepEvery  = 10 * time.Minute // cleanup of the expired ones, inside the calls
)

type attempts struct {
	n     int
	last  time.Time
	until time.Time
}

// stale: entry to forget (no errors for an hour and block over).
func (a *attempts) stale(now time.Time) bool {
	return now.Sub(a.last) > forgetAfter && now.After(a.until)
}

func NewLimiter() *Limiter { return &Limiter{fail: map[string]*attempts{}} }

func (l *Limiter) clock() time.Time {
	if l.now != nil {
		return l.now()
	}
	return time.Now()
}

// sweep removes the expired entries, at most every sweepEvery: the cost is spread
// over the calls, even without errors. With the lock held.
func (l *Limiter) sweep(now time.Time) {
	if now.Sub(l.swept) < sweepEvery {
		return
	}
	l.swept = now
	for k, a := range l.fail {
		if a.stale(now) {
			delete(l.fail, k)
		}
	}
}

// makeRoom makes room for need new entries when the cap is full. First the
// expired ones; then the unblocked ones with the oldest last error (up to a
// tenth of the cap, so it is not redone at every entry); the blocked ones only if
// nothing else is left, and only as many as needed: a wave of new addresses does not
// unblock whoever is blocked. The entries in keep (those of the call) stay.
// With the lock held.
func (l *Limiter) makeRoom(now time.Time, need int, keep []string) {
	l.swept = time.Time{}
	l.sweep(now)
	if len(l.fail)+need <= maxEntries {
		return
	}
	type entry struct {
		key  string
		last time.Time
	}
	var free, blocked []entry
	for k, a := range l.fail {
		if slices.Contains(keep, k) {
			continue
		}
		if a.until.After(now) {
			blocked = append(blocked, entry{k, a.last})
		} else {
			free = append(free, entry{k, a.last})
		}
	}
	older := func(x, y entry) int { return x.last.Compare(y.last) }
	slices.SortFunc(free, older)
	drop := len(l.fail) + need - maxEntries + maxEntries/10
	for _, e := range free[:min(drop, len(free))] {
		delete(l.fail, e.key)
	}
	// blocked: only as many as needed (1 or 2), the oldest each time
	for over := len(l.fail) + need - maxEntries; over > 0 && len(blocked) > 0; over-- {
		i := 0
		for j := range blocked {
			if older(blocked[j], blocked[i]) < 0 {
				i = j
			}
		}
		delete(l.fail, blocked[i].key)
		blocked = slices.Delete(blocked, i, i+1)
	}
}

// Wait: how long before one can try again (0 = right away).
func (l *Limiter) Wait(keys ...string) time.Duration {
	l.mu.Lock()
	defer l.mu.Unlock()
	var w time.Duration
	now := l.clock()
	l.sweep(now)
	for _, k := range keys {
		if a := l.fail[k]; a != nil && a.until.After(now) && a.until.Sub(now) > w {
			w = a.until.Sub(now)
		}
	}
	return w
}

// Start reserves an attempt before the check, so attempts sent together cannot
// all pass before the first error is counted: for each key no more are open at
// once than the errors left before the block. wait > 0: refused. Otherwise done
// must be called once, after Fail or OK.
func (l *Limiter) Start(keys ...string) (done func(), wait time.Duration) {
	if w := l.Wait(keys...); w > 0 {
		return nil, w
	}
	tries := DefaultTries
	if l.Limits != nil {
		tries, _ = l.Limits()
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.clock()
	for _, k := range keys {
		left := tries
		if a := l.fail[k]; a != nil && !a.stale(now) {
			if a.until.After(now) { // blocked since Wait
				return nil, a.until.Sub(now)
			}
			left -= a.n
		}
		if l.open[k] >= max(left, 1) {
			return nil, time.Second
		}
	}
	if l.open == nil {
		l.open = map[string]int{}
	}
	for _, k := range keys {
		l.open[k]++
	}
	return func() {
		l.mu.Lock()
		defer l.mu.Unlock()
		for _, k := range keys {
			if l.open[k]--; l.open[k] <= 0 {
				delete(l.open, k)
			}
		}
	}, 0
}

// Fail: after tries errors (5) blocks for 1 minute, then doubles up to the
// maximum (30 minutes).
// Fail counts one error for each key. Returns the keys that with this
// error are blocked (during a block Wait refuses before getting here,
// so every key returned is a new or longer block).
func (l *Limiter) Fail(keys ...string) (blocked []string) {
	tries, maxWait := DefaultTries, DefaultWait
	if l.Limits != nil {
		tries, maxWait = l.Limits()
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.clock()
	l.sweep(now)
	need := 0
	for _, k := range keys {
		if l.fail[k] == nil {
			need++
		}
	}
	if need > 0 && len(l.fail)+need > maxEntries {
		l.makeRoom(now, need, keys)
	}
	for _, k := range keys {
		a := l.fail[k]
		if a == nil || a.stale(now) {
			// new entry, or expired but not yet removed: start again from zero
			a = &attempts{}
			l.fail[k] = a
		}
		a.n++
		a.last = now
		if a.n >= tries {
			a.until = now.Add(min(time.Minute<<min(a.n-tries, 11), maxWait))
			blocked = append(blocked, k)
		}
	}
	return blocked
}

// Hold blocks a key for at least d (long block for whoever starts again).
func (l *Limiter) Hold(key string, d time.Duration) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.clock()
	a := l.fail[key]
	if a == nil {
		if len(l.fail)+1 > maxEntries {
			l.makeRoom(now, 1, []string{key})
		}
		a = &attempts{}
		l.fail[key] = a
	}
	a.last = now
	if until := now.Add(d); until.After(a.until) {
		a.until = until
	}
}

// Block: a key blocked now and until when.
type Block struct {
	Key   string
	Until time.Time
}

// Blocked: the keys blocked now, the longest-lasting first.
func (l *Limiter) Blocked() []Block {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.clock()
	var list []Block
	for k, a := range l.fail {
		if a.until.After(now) {
			list = append(list, Block{k, a.until})
		}
	}
	slices.SortFunc(list, func(x, y Block) int {
		if c := y.Until.Compare(x.Until); c != 0 {
			return c
		}
		return strings.Compare(x.Key, y.Key)
	})
	return list
}

// OK forgets the keys: errors and blocks (also used by Unblock).
func (l *Limiter) OK(keys ...string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.sweep(l.clock())
	for _, k := range keys {
		delete(l.fail, k)
	}
}
