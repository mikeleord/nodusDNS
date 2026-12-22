package queryhistory

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"nodusdns/internal/pblog"
	"nodusdns/internal/plugins"
)

type lab struct {
	*Module
	t   *testing.T
	dir string
	at  time.Time
	n   int
}

func newLab(t *testing.T, conf string) *lab {
	l := &lab{t: t, dir: t.TempDir(), at: time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC)}
	l.Module = &Module{Now: func() time.Time { return l.at }}
	l.Setup(l.dir, func() *time.Location { return time.UTC })
	l.tick(conf)
	t.Cleanup(l.Stop)
	return l
}

func (l *lab) tick(conf string) {
	l.t.Helper()
	if _, err := l.Tick(context.Background(), plugins.Input{Config: json.RawMessage(conf)}); err != nil {
		l.t.Fatal(err)
	}
}

// ask: a query without its answer.
func (l *lab) ask(dev int64, name, why string, blocked bool) pblog.Message {
	l.n++
	q := pblog.Message{ID: fmt.Sprint("id", l.n), At: l.at, Device: dev, From: []byte{10, 0, 0, 7}, QName: name + ".", QType: 1, QClass: 1, Proto: "DoT"}
	l.Query(q, why, blocked)
	return q
}

func (l *lab) reply(q pblog.Message, from string, rcode uint32, answer ...string) {
	q.QueryAt, q.At = q.At, q.At.Add(12*time.Millisecond)
	q.ServerIdentity, q.RCode, q.Answer = from, rcode, answer
	l.Answer(q)
}

func (l *lab) names(f Filter) []string {
	l.t.Helper()
	rs, err := l.Search(f, 100)
	if err != nil {
		l.t.Fatal(err)
	}
	out := []string{}
	for _, r := range rs {
		out = append(out, r.Name)
	}
	return out
}

func (l *lab) want(what string, f Filter, names ...string) {
	l.t.Helper()
	if got := l.names(f); fmt.Sprint(got) != fmt.Sprint(names) {
		l.t.Errorf("%s: %v, want %v", what, got, names)
	}
}

func p[T any](v T) *T { return &v }

func TestRecord(t *testing.T) {
	l := newLab(t, "")
	if _, err := os.Stat(filepath.Join(l.dir, "query_log_on")); err != nil {
		t.Error("dnsdist is not told to send the answers")
	}
	l.reply(l.ask(1, "WWW.Example.com", "", false), pblog.FromResolver, 0, "CNAME cdn.example.net", "A 192.0.2.1")
	l.at = l.at.Add(time.Second)
	l.reply(l.ask(2, "ads.example.org", "list", true), pblog.FromLocal, 3)
	l.at = l.at.Add(time.Second)
	q := l.ask(0, "alias.example.org", "", false)
	l.Blocked(q, "cname")
	l.reply(q, pblog.FromResolver, 0)
	l.at = l.at.Add(time.Second)
	l.reply(l.ask(1, "notexample.com", "", false), pblog.FromResolver, 2)
	l.at = l.at.Add(time.Second)
	l.ask(1, "lost.example.com", "", false)
	l.at = l.at.Add(noAnswer + time.Second)

	rs, err := l.Search(Filter{}, 100)
	if err != nil || len(rs) != 5 {
		t.Fatalf("%d rows, %v", len(rs), err)
	}
	if r := rs[4]; r.Name != "www.example.com" || r.Device != 1 || r.Took != 12*time.Millisecond || r.Answer != "CNAME cdn.example.net, A 192.0.2.1" ||
		r.Proto != "DoT" || r.Class != 1 || r.From != pblog.FromResolver || r.IP.IsValid() {
		t.Errorf("wrong row: %+v", r)
	}
	if r := rs[2]; !r.Blocked || r.Why != "cname" {
		t.Errorf("block after the answer: %+v", r)
	}
	if r := rs[0]; r.Name != "lost.example.com" || r.From != "" {
		t.Errorf("query without answer: %+v", r)
	}
	l.want("exact", Filter{Domain: "example.com"})
	l.want("under", Filter{Domain: "*.example.com"}, "lost.example.com", "www.example.com")
	l.want("domain itself", Filter{Domain: "*.www.example.com"}, "www.example.com")
	l.want("blocked", Filter{Blocked: p(true)}, "alias.example.org", "ads.example.org")
	l.want("problems", Filter{Problems: true}, "lost.example.com", "notexample.com", "alias.example.org", "ads.example.org")
	l.want("servfail", Filter{RCode: p(uint32(2))}, "notexample.com")
	l.want("noerror", Filter{RCode: p(uint32(0))}, "alias.example.org", "www.example.com")
	l.want("device", Filter{Device: p(int64(0))}, "alias.example.org")
	l.want("older", Filter{Before: rs[2].Pos}, "ads.example.org", "www.example.com")
	l.want("range", Filter{From: rs[3].At, To: rs[1].At}, "alias.example.org", "ads.example.org")

	for _, f := range []string{"querylog-2026-12-21.db", ""} {
		fi, err := os.Stat(filepath.Join(l.dir, "querylog", f))
		if err != nil || fi.Mode().Perm()&0o077 != 0 {
			t.Errorf("%q readable by others: %v %v", f, fi, err)
		}
	}
}

func TestChoices(t *testing.T) {
	l := newLab(t, `{"only_problems": true, "save_ip": true, "save_answers": false, "only_devices": [1, 2], "skip_devices": [2]}`)
	l.reply(l.ask(1, "fine.example", "", false), pblog.FromResolver, 0, "A 192.0.2.1")
	l.reply(l.ask(1, "missing.example", "", false), pblog.FromResolver, 3)
	l.reply(l.ask(2, "skipped.example", "list", true), pblog.FromLocal, 0)
	l.reply(l.ask(3, "other.example", "list", true), pblog.FromLocal, 0)
	rs, _ := l.Search(Filter{}, 100)
	if len(rs) != 1 || rs[0].Name != "missing.example" || rs[0].IP.String() != "10.0.0.7" {
		t.Errorf("%+v", rs)
	}
}

func TestDays(t *testing.T) {
	l := newLab(t, `{"days": 1}`)
	for i := range 4 {
		l.reply(l.ask(1, fmt.Sprintf("day%d.example", i), "", false), pblog.FromResolver, 0)
		l.tick(`{"days": 1}`)
		l.at = l.at.AddDate(0, 0, 1)
	}
	l.at = l.at.AddDate(0, 0, -1)
	l.want("today and yesterday", Filter{}, "day3.example", "day2.example")

	// the space: the oldest day goes, today never does
	old := filepath.Join(l.dir, "querylog", "querylog-2026-12-23.db")
	if err := os.Truncate(old+"-wal", 0); err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
	if err := os.Truncate(old, 11<<20); err != nil {
		t.Fatal(err)
	}
	l.tick(`{"days": 30, "max_mb": 10}`)
	l.want("space", Filter{}, "day3.example")
	if l.Status().Full {
		t.Error("full after making room")
	}

	// a turned off module lets the files expire
	l.Stop()
	l.at = l.at.AddDate(0, 0, 2)
	if err := l.Expire([]byte(`{"days": 1}`)); err != nil {
		t.Fatal(err)
	}
	if s := l.Status(); s.Days != 0 || s.On {
		t.Errorf("%+v", s)
	}
}

func TestFull(t *testing.T) {
	l := newLab(t, "")
	l.reply(l.ask(1, "one.example", "", false), pblog.FromResolver, 0)
	l.tick("")
	l.mu.Lock()
	l.conf.MaxMB = 0 // today is already over
	l.mu.Unlock()
	if err := l.prune(); err != nil {
		t.Fatal(err)
	}
	l.reply(l.ask(1, "two.example", "", false), pblog.FromResolver, 0)
	if s := l.Status(); !s.Full || s.Lost != 1 || s.Days != 1 {
		t.Errorf("%+v", s)
	}
	l.want("today stays", Filter{}, "one.example")
}

func TestStopAndWipe(t *testing.T) {
	l := newLab(t, "")
	l.reply(l.ask(1, "kept.example", "", false), pblog.FromResolver, 0)
	l.ask(1, "waiting.example", "", false)
	l.Stop()
	if _, err := os.Stat(filepath.Join(l.dir, "query_log_on")); !os.IsNotExist(err) {
		t.Error("dnsdist still sends the answers")
	}
	l.reply(l.ask(1, "off.example", "", false), pblog.FromResolver, 0)
	l.want("off", Filter{}, "waiting.example", "kept.example")
	if l.pending != nil || l.rows != nil || l.today != nil {
		t.Error("memory not freed")
	}
	l.tick("") // the same file goes on
	l.reply(l.ask(1, "kept.example", "", false), pblog.FromResolver, 0)
	l.want("on again", Filter{Domain: "kept.example"}, "kept.example", "kept.example")
	if err := l.Wipe(); err != nil {
		t.Fatal(err)
	}
	l.want("wiped", Filter{})
	if ents, _ := os.ReadDir(filepath.Join(l.dir, "querylog")); len(ents) != 0 {
		t.Errorf("files left: %v", ents)
	}
}

// A disk that does not work: the rows wait, then they are written.
func TestDiskError(t *testing.T) {
	l := newLab(t, "")
	dir := filepath.Join(l.dir, "querylog")
	os.Remove(dir)
	os.WriteFile(dir, nil, 0o600) // a file in place of the folder
	l.reply(l.ask(1, "one.example", "", false), pblog.FromResolver, 0)
	if l.Flush() == nil {
		t.Fatal("no error")
	}
	if s := l.Status(); s.Waiting != 1 || s.Lost != 0 {
		t.Errorf("%+v", s)
	}
	os.Remove(dir)
	l.want("written later", Filter{}, "one.example")
}

// Many queries together with readings and roundings: no row is lost.
func TestTogether(t *testing.T) {
	l := newLab(t, "")
	var wg sync.WaitGroup
	for g := range 4 {
		wg.Go(func() {
			for i := range 3000 {
				q := pblog.Message{ID: fmt.Sprintf("%d-%d", g, i), At: l.at, QName: fmt.Sprintf("n%d.example.", i%50)}
				l.Query(q, "", false)
				q.ServerIdentity = pblog.FromResolver
				l.Answer(q)
			}
		})
	}
	for range 10 {
		if _, err := l.Search(Filter{}, 10); err != nil {
			t.Error(err)
		}
		l.tick("")
	}
	wg.Wait()
	rs, err := l.Search(Filter{}, 20000)
	if err != nil || len(rs) != 12000 || l.Status().Lost != 0 {
		t.Errorf("%d rows, lost %d, %v", len(rs), l.Status().Lost, err)
	}
}

// The disk almost full: below 500 MB nothing is written, above 700 MB the
// recording starts again; in between it goes on as it was.
func TestLowDisk(t *testing.T) {
	l := newLab(t, "")
	free, bad := uint64(0), error(nil)
	l.Free = func(path string) (uint64, uint64, error) {
		if path != filepath.Join(l.dir, "querylog") {
			t.Errorf("free space read on %s", path)
		}
		return free, 10 << 30, bad
	}
	ask := func(name string) { l.reply(l.ask(1, name, "", false), pblog.FromResolver, 0) }
	round := func(mb uint64, low bool) {
		t.Helper()
		free = mb << 20
		l.tick("")
		if s := l.Status(); s.LowDisk != low || s.Free != free {
			t.Errorf("%d MB free: %+v", mb, s)
		}
	}
	round(600, false) // between the two values, never stopped
	ask("one.example")
	round(500, false)

	ask("minute.example") // arrived before the check: not written, not kept
	l.ask(1, "noanswer.example", "", false)
	round(499, true)
	if s := l.Status(); s.Lost != 1 || s.Waiting != 0 {
		t.Errorf("rows of the last minute: %+v", s)
	}
	_, rows, end, ok := l.Live()
	if !ok {
		t.Fatal("no live view while paused")
	}
	defer end()
	for i := range 50 {
		ask(fmt.Sprintf("lost%d.example", i))
	}
	if len(rows) != 50 {
		t.Errorf("live view while paused: %d rows", len(rows))
	}
	l.want("history while paused", Filter{}, "one.example")
	if rs, err := l.Merge(l.Today(), Filter{}, 0, 10); err != nil || len(rs) != 1 {
		t.Errorf("merged while paused: %v %v", rs, err)
	}
	old := filepath.Join(l.dir, "querylog", "querylog-2026-12-20.db")
	os.WriteFile(old, nil, 0o600)
	l.at = l.at.Add(noAnswer + time.Second)
	round(700, true) // not above 700 yet
	if s := l.Status(); s.Lost != 52 || s.Waiting != 0 || len(l.rows) != 0 || len(l.pending) != 0 {
		t.Errorf("counted, not kept: %+v, pending %d", s, len(l.pending))
	}
	if _, err := os.Stat(old); err != nil {
		t.Errorf("a day deleted because of the disk: %v", err)
	}
	l.tick(`{"days": 1}`)
	l.at = l.at.AddDate(0, 0, 1)
	l.tick(`{"days": 1}`) // the days expire also while paused
	if _, err := os.Stat(old); !os.IsNotExist(err) {
		t.Errorf("expired day still there while paused: %v", err)
	}
	round(701, false)
	ask("again.example")
	l.want("recording again", Filter{}, "again.example", "one.example")

	// the free space cannot be read: it records, also if it was paused
	round(100, true)
	bad = fmt.Errorf("statfs failed")
	l.tick("")
	ask("unknown.example")
	l.want("unknown free space", Filter{}, "unknown.example", "again.example", "one.example")
	if l.Status().LowDisk {
		t.Error("paused without knowing the free space")
	}

	bad = nil
	round(100, true)
	l.Stop()
	if s := l.Status(); s.LowDisk || s.Lost != 0 {
		t.Errorf("off: %+v", s)
	}
}

// The rows cannot be written: the old days expire in the same round.
func TestPruneAfterError(t *testing.T) {
	l := newLab(t, "")
	dir := filepath.Join(l.dir, "querylog")
	old := filepath.Join(dir, "querylog-2026-12-01.db")
	os.WriteFile(old, nil, 0o600)
	os.Mkdir(filepath.Join(dir, "querylog-2026-12-21.db"), 0o700) // in place of the file of today
	l.reply(l.ask(1, "one.example", "", false), pblog.FromResolver, 0)
	if _, err := l.Tick(context.Background(), plugins.Input{}); err == nil {
		t.Error("the error is hidden")
	}
	if _, err := os.Stat(old); !os.IsNotExist(err) {
		t.Errorf("old day still there: %v", err)
	}
	if s := l.Status(); s.Waiting != 1 || s.Lost != 0 {
		t.Errorf("the rows must wait: %+v", s)
	}
}
