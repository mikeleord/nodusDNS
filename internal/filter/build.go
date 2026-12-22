package filter

// Compiling the lists with little memory.
//
// The domains never all stay in memory as text. The lists are read
// twice from disk, one line at a time:
//  1. for each domain only an 8-byte fingerprint is kept, to know which
//     domains are there (duplicates, subdomains already covered, limit);
//  2. the domains to block go straight into block.cdb.
//
// 16 bytes per domain stay in memory: they are needed by "Is this domain
// blocked?" to tell which lists contain it.

import (
	"bufio"
	"errors"
	"hash/maphash"
	"os"
	"slices"
	"strconv"
	"strings"

	"nodusdns/internal/cdb"
)

var (
	ErrLimit  = errors.New("List not loaded: it would exceed the domain limit.")
	ErrMemory = errors.New("List not loaded: not enough free memory. It will be retried automatically in a few minutes.")
)

const (
	MinLimit = 10_000
	MaxLimit = 50_000_000
	// memory that must stay free for the rest of the server
	memReserve = 64 << 20
)

// random seed: nobody can prepare a list with colliding fingerprints
var seed = maphash.MakeSeed()

func fingerprint(d string) uint64 { return maphash.String(seed, d) }

// domainIndex: sorted fingerprints and, for each one, the bits of the lists.
type domainIndex struct {
	keys []uint64
	mask []uint64
}

func (x domainIndex) lists(d string) uint64 {
	if i, ok := slices.BinarySearch(x.keys, fingerprint(d)); ok {
		return x.mask[i]
	}
	return 0
}

type builder struct {
	limit int      // maximum of distinct domains in the lists
	keys  []uint64 // fingerprints of the loaded lists, sorted and without duplicates
	cur   []uint64 // fingerprints of the list being read (reused)

	allow map[string]string // exceptions of the lists -> list name
	pats  []pattern         // wildcards and regexes, personal ones first
}

// listFile: a cached list.
type listFile struct{ name, path, format string }

// add reads a list. If it goes over the limit, or the free memory
// is not enough, the whole list stays out.
func (b *builder) add(f *os.File, l listFile) (n, skipped int, err error) {
	if st, err := f.Stat(); err == nil {
		// fingerprints, union and tables: about twice the file
		if free := memAvailable(); free > 0 && free < memReserve+2*st.Size() {
			return 0, 0, ErrMemory
		}
	}
	b.cur = b.cur[:0]
	over := false
	// they are added at the end, only if the list fits
	var allow []string
	var pats []pattern
	n, skipped, err = ParseList(f, l.format, Sink{Allow: func(d string) bool {
		if len(b.allow)+len(allow) >= maxListAllow {
			return false
		}
		allow = append(allow, d)
		return true
	}, Pattern: func(expr string, al bool) bool {
		if len(b.pats)+len(pats) >= maxPatterns {
			return false
		}
		p, ok := newPattern(expr, al, false, l.name)
		if ok {
			pats = append(pats, p)
		}
		return ok
	}, Block: func(d string) {
		if over {
			return
		}
		if len(b.cur) == cap(b.cur) && len(b.cur) >= b.limit {
			// many duplicates or list too large? the repeated ones are removed
			slices.Sort(b.cur)
			b.cur = slices.Compact(b.cur)
			if over = len(b.cur) > b.limit; over {
				return
			}
		}
		b.cur = append(b.cur, fingerprint(d))
	}})
	if over {
		return 0, 0, ErrLimit
	}
	slices.Sort(b.cur)
	b.cur = slices.Compact(b.cur)
	fresh := 0
	merge(b.keys, b.cur, func(_ uint64, isNew bool) {
		if isNew {
			fresh++
		}
	})
	if len(b.keys)+fresh > b.limit {
		return 0, 0, ErrLimit
	}
	if fresh > 0 {
		out := make([]uint64, 0, len(b.keys)+fresh)
		merge(b.keys, b.cur, func(k uint64, _ bool) { out = append(out, k) })
		b.keys = out
	}
	if b.allow == nil {
		b.allow = map[string]string{}
	}
	for _, d := range allow {
		if b.allow[d] == "" {
			b.allow[d] = l.name
		}
	}
	b.pats = append(b.pats, pats...)
	return n, skipped, err
}

// merge walks in order the union of a and c (sorted, without duplicates).
func merge(a, c []uint64, visit func(k uint64, isNew bool)) {
	i := 0
	for _, k := range c {
		for i < len(a) && a[i] < k {
			visit(a[i], false)
			i++
		}
		if i < len(a) && a[i] == k {
			continue // the next round visits it, from a
		}
		visit(k, true)
	}
	for ; i < len(a); i++ {
		visit(a[i], false)
	}
}

// write rereads the lists and writes the domains to path, plus those of extra
// (services and personal blocks). A domain covered by one of its "parents" is not
// needed: dnsdist also blocks the subdomains.
func (b *builder) write(path string, lists []listFile, extra map[string]bool) (domainIndex, int, error) {
	b.cur = nil
	x := domainIndex{keys: b.keys, mask: make([]uint64, len(b.keys))}
	has := func(d string) bool { return extra[d] || x.has(d) }
	// at most one entry per fingerprint, plus services and personal blocks
	w, err := cdb.CreateSize(path, len(b.keys)+len(extra))
	if err != nil {
		return x, 0, err
	}
	defer w.Abort()
	one := []byte("1")
	var werr error
	for bit, l := range lists {
		f, err := os.Open(l.path)
		if err != nil {
			return x, 0, err
		}
		_, _, err = ParseList(f, l.format, Sink{Block: func(d string) {
			i, ok := slices.BinarySearch(x.keys, fingerprint(d))
			if !ok || werr != nil {
				return
			}
			first := x.mask[i] == 0
			x.mask[i] |= 1 << bit
			if first && !coveredByParent(d, has) {
				werr = w.Add(d, one)
			}
		}})
		f.Close()
		// an unreadable line stops the list at the same point as the first
		// reading, where it was already reported
		if werr == nil && err != nil && !errors.Is(err, bufio.ErrTooLong) {
			werr = err
		}
		if werr != nil {
			return x, 0, werr
		}
	}
	for d := range extra {
		if !x.has(d) && !coveredByParent(d, has) {
			if err := w.Add(d, one); err != nil {
				return x, 0, err
			}
		}
	}
	return x, w.Len(), w.Commit()
}

func (x domainIndex) has(d string) bool {
	_, ok := slices.BinarySearch(x.keys, fingerprint(d))
	return ok
}

func coveredByParent(d string, has func(string) bool) bool {
	s := d
	for {
		i := strings.IndexByte(s, '.')
		if i < 0 {
			return false
		}
		s = s[i+1:]
		if !strings.Contains(s, ".") {
			return false
		}
		if has(s) {
			return true
		}
	}
}

// ---- domain limit ----

// AutoLimit: how many domains this server can handle comfortably, based on the RAM
// (about 3 million per GB).
func AutoLimit() int {
	total := MemTotal()
	if total <= 0 {
		return 3_000_000
	}
	return autoLimit(total)
}

func autoLimit(total int64) int {
	n := int(total>>20) * 3000
	return min(max(n/100_000*100_000, 500_000), 20_000_000)
}

// MemTotal: the RAM of the server in bytes, 0 if unknown.
func MemTotal() int64 { return meminfo("MemTotal:") }

// LimitSetting: the limit chosen in the panel, 0 = automatic.
func (m *Manager) LimitSetting() int {
	n, _ := strconv.Atoi(m.st.Setting("list_limit", "0"))
	return n
}

// DomainLimit: the limit in force.
func (m *Manager) DomainLimit() int {
	if n := m.LimitSetting(); n > 0 {
		return n
	}
	return AutoLimit()
}

// SetLimit saves the limit (0 = automatic) and recompiles.
func (m *Manager) SetLimit(n int) error {
	if n != 0 && (n < MinLimit || n > MaxLimit) {
		return errors.New("limit out of range")
	}
	if err := m.st.SetSetting("list_limit", strconv.Itoa(n)); err != nil {
		return err
	}
	m.RebuildAsync()
	return nil
}

// memAvailable: memory the system can still give, in bytes (0 = unknown).
var memAvailable = func() int64 { return meminfo("MemAvailable:") }

func meminfo(key string) int64 {
	b, err := os.ReadFile("/proc/meminfo")
	if err != nil {
		return 0
	}
	for line := range strings.Lines(string(b)) {
		if f := strings.Fields(line); len(f) >= 2 && f[0] == key {
			kb, _ := strconv.ParseInt(f[1], 10, 64)
			return kb << 10
		}
	}
	return 0
}
