package filter

import (
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"nodusdns/internal/cdb"
	"nodusdns/internal/pblog"
)

// TestQueryLogDnsdist: what the real dnsdist sends to the app. With the query
// log off only the queries, with the reason of the blocks; with it on also the
// answers, with the same ID as the query.
func TestQueryLogDnsdist(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	var mu sync.Mutex
	var got []pblog.Message
	go pblog.Serve(ln, func(m pblog.Message) {
		mu.Lock()
		defer mu.Unlock()
		m.From = nil // points to the reading buffer
		got = append(got, m)
	})
	var flag string
	lab := newDnsdistLabConf(t, func(m *Manager, dir string) {
		flag = filepath.Join(dir, "query_log_on")
		for name, dom := range map[string]string{"block": "list.example", "hard": "mine.example", "plugin_block": "plug.example", "nx": "canary.example"} {
			if err := cdb.WriteFile(filepath.Join(dir, name+".cdb"), []string{dom}, []byte("1")); err != nil {
				t.Fatal(err)
			}
		}
	}, func(string) string { return fmt.Sprintf("ndLoggerAddr = %q\n", ln.Addr()) })

	// messages for a name, after asking it
	ask := func(name string, want int) []pblog.Message {
		t.Helper()
		mu.Lock()
		got = nil
		mu.Unlock()
		if code, _ := lab.ask("127.0.0.1", "", name); code != 200 {
			t.Fatalf("%s: HTTP %d", name, code)
		}
		var out []pblog.Message
		for end := time.Now().Add(3 * time.Second); time.Now().Before(end); time.Sleep(50 * time.Millisecond) {
			out = nil
			mu.Lock()
			for _, m := range got {
				if strings.TrimSuffix(m.QName, ".") == name {
					out = append(out, m)
				}
			}
			mu.Unlock()
			if len(out) >= want {
				break
			}
		}
		return out
	}
	reasons := map[string]string{"list.example": "list", "mine.example": "personal", "plug.example": "plugin", "canary.example": "bypass"}
	for name, why := range reasons {
		ms := ask(name, 1)
		if len(ms) != 1 || ms[0].Type != pblog.TypeQuery || ms[0].ServerIdentity != "blocked:"+why {
			t.Errorf("log off, %s: %+v", name, ms)
		}
	}
	// blocked by looking at the answer: the query as allowed, then the reason
	for name, why := range map[string]string{"alias.example": "cname", "rebind.example": "rebind"} {
		ms := ask(name, 2)
		if len(ms) != 2 || ms[0].ServerIdentity != "ok" || ms[1].Type != pblog.TypeResponse || ms[1].ServerIdentity != "blocked:"+why {
			t.Errorf("log off, %s: %+v", name, ms)
		}
	}
	mu.Lock()
	got = nil
	mu.Unlock()
	ask("public.example", 1)
	time.Sleep(500 * time.Millisecond)
	mu.Lock()
	for _, m := range got {
		if m.Type == pblog.TypeResponse {
			t.Errorf("log off, but an answer arrived: %+v", m)
		}
	}
	mu.Unlock()

	if err := os.WriteFile(flag, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	for end := time.Now().Add(15 * time.Second); len(ask("public.example", 2)) < 2; {
		if time.Now().After(end) {
			t.Fatal("log on, but the answers do not arrive")
		}
	}
	ms := ask("public.example", 2)
	if len(ms) != 2 {
		t.Fatalf("messages: %+v", ms)
	}
	q, a := ms[0], ms[1]
	if q.ID == "" || q.ID != a.ID || a.ServerIdentity != pblog.FromResolver || a.QClass != 1 ||
		len(a.Answer) != 1 || a.Answer[0] != "A 9.9.9.9" || a.QueryAt.IsZero() || a.At.Before(a.QueryAt) {
		t.Errorf("query %+v\nanswer %+v", q, a)
	}
	for name := range reasons {
		ms := ask(name, 2)
		if len(ms) != 2 || ms[0].ID != ms[1].ID || ms[1].ServerIdentity != pblog.FromLocal {
			t.Errorf("log on, %s: %+v", name, ms)
		}
	}

	os.Remove(flag)
	for end := time.Now().Add(15 * time.Second); len(ask("public.example", 2)) > 1; {
		if time.Now().After(end) {
			t.Fatal("log turned off, but the answers still arrive")
		}
	}
}
