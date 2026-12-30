package backup

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"database/sql"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"nodusdns/internal/store"
)

func open(t *testing.T, dir string) *store.Store {
	t.Helper()
	db, err := store.Open(filepath.Join(dir, dbName), nil)
	if err != nil {
		t.Fatal(err)
	}
	return db
}

func TestRoundTrip(t *testing.T) {
	dir := t.TempDir()
	db := open(t, dir)
	db.SetSetting("server_name", "dns.home.example")
	db.AddDaily("2026-12-06", 100, 10)
	os.MkdirAll(filepath.Join(dir, "acme"), 0o700)
	os.WriteFile(filepath.Join(dir, "acme", "secrets.json"), []byte(`{"x":1}`), 0o600)
	m := &Manager{Store: db, DataDir: dir}
	os.MkdirAll(filepath.Join(dir, KeysDir), 0o700)
	os.WriteFile(filepath.Join(dir, KeysDir, "db.key"), bytes.Repeat([]byte{1}, 32), 0o600)
	os.WriteFile(filepath.Join(dir, notifyName), []byte(`{"n":1}`), 0o600)

	var plain, full bytes.Buffer
	if err := m.Write(&plain, false, ""); err != nil {
		t.Fatal(err)
	}
	if err := m.Write(&full, true, ""); err != nil {
		t.Fatal(err)
	}
	if names := list(t, plain.Bytes()); strings.Contains(names, "acme/") || strings.Contains(names, KeysDir+"/") || !strings.Contains(names, notifyName) {
		t.Errorf("without secrets it contains: %s", names)
	}
	if names := list(t, full.Bytes()); !strings.Contains(names, "acme/secrets.json") || !strings.Contains(names, KeysDir+"/db.key") {
		t.Errorf("with secrets acme is missing: %s", names)
	}

	// changes after the backup, then restore
	db.SetSetting("server_name", "other.example")
	os.WriteFile(filepath.Join(dir, "acme", "secrets.json"), []byte(`{"x":2}`), 0o600)
	os.WriteFile(filepath.Join(dir, notifyName), []byte(`{"n":2}`), 0o600)
	man, err := m.Stage(bytes.NewReader(full.Bytes()))
	if err != nil {
		t.Fatal(err)
	}
	if !man.Secrets || man.App != "nodusDNS" {
		t.Errorf("manifest: %+v", man)
	}
	if fs := m.List(); len(fs) != 1 || fs[0].Note != "before restore" {
		t.Errorf("copy before the restore: %+v", fs)
	}
	db.Close()
	ok, err := ApplyStaged(dir)
	if err != nil || !ok {
		t.Fatalf("apply: %v %v", ok, err)
	}
	db = open(t, dir)
	defer db.Close()
	if v := db.Setting("server_name", ""); v != "dns.home.example" {
		t.Errorf("server_name after the restore: %q", v)
	}
	if d, _ := db.Daily(30); len(d) != 1 || d[0].Queries != 100 {
		t.Errorf("daily totals: %+v", d)
	}
	if b, _ := os.ReadFile(filepath.Join(dir, "acme", "secrets.json")); string(b) != `{"x":1}` {
		t.Errorf("secrets: %s", b)
	}
	if b, _ := os.ReadFile(filepath.Join(dir, notifyName)); string(b) != `{"n":1}` {
		t.Errorf("notify.json: %s", b)
	}
	if ok, _ := ApplyStaged(dir); ok {
		t.Error("the restore must be applied only once")
	}
}

// The copy before an update has the tables as the earlier version left them,
// also while that version is running, and can be restored.
func TestBeforeUpdate(t *testing.T) {
	for _, running := range []bool{true, false} {
		dir := t.TempDir()
		if _, err := BeforeUpdate(dir); err == nil {
			t.Fatal("no database: it had to fail")
		}
		if _, err := os.Stat(filepath.Join(dir, dbName)); err == nil {
			t.Fatal("it created an empty database")
		}
		db := open(t, dir)
		db.SetSetting("server_name", "dns.home.example")
		db.Close()
		raw, err := sql.Open("sqlite", filepath.Join(dir, dbName))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := raw.Exec(`ALTER TABLE sources DROP COLUMN format`); err != nil {
			t.Fatal(err)
		}
		if !running {
			raw.Close()
		}
		p, err := BeforeUpdate(dir)
		if err != nil {
			t.Fatal(err)
		}
		if fi, err := os.Stat(p); err != nil || fi.Mode().Perm() != 0o600 {
			t.Errorf("permissions of the copy: %v %v", fi, err)
		}
		raw.Close()
		m := &Manager{DataDir: dir}
		if fs := m.List(); len(fs) != 1 || fs[0].Note != "before update" {
			t.Errorf("copies: %+v", fs)
		}
		b, _ := os.ReadFile(p)
		cp := filepath.Join(t.TempDir(), dbName)
		os.WriteFile(cp, extract(t, b, dbName), 0o600)
		raw, _ = sql.Open("sqlite", cp)
		var n int
		raw.QueryRow(`SELECT count(*) FROM pragma_table_info('sources') WHERE name='format'`).Scan(&n)
		raw.Close()
		if n != 0 {
			t.Error("the copy already has the tables of the new version")
		}

		db = open(t, dir) // the new version starts, then the copy is restored
		db.SetSetting("server_name", "other.example")
		m.Store = db
		if _, err := m.Stage(bytes.NewReader(b)); err != nil {
			t.Fatal(err)
		}
		db.Close()
		if ok, err := ApplyStaged(dir); !ok || err != nil {
			t.Fatal(ok, err)
		}
		db = open(t, dir)
		if v := db.Setting("server_name", ""); v != "dns.home.example" {
			t.Errorf("server_name after the restore: %q", v)
		}
		db.Close()
	}
}

func extract(t *testing.T, b []byte, name string) []byte {
	t.Helper()
	gz, err := gzip.NewReader(bytes.NewReader(b))
	if err != nil {
		t.Fatal(err)
	}
	for tr := tar.NewReader(gz); ; {
		h, err := tr.Next()
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if h.Name == name {
			out, _ := io.ReadAll(tr)
			return out
		}
	}
}

// A backup without notify.json (earlier version) keeps the current one.
func TestRestoreKeepsNotify(t *testing.T) {
	dir := t.TempDir()
	db := open(t, dir)
	m := &Manager{Store: db, DataDir: dir}
	var buf bytes.Buffer
	if err := m.Write(&buf, false, ""); err != nil {
		t.Fatal(err)
	}
	os.WriteFile(filepath.Join(dir, notifyName), []byte(`{"n":3}`), 0o600)
	if _, err := m.Stage(bytes.NewReader(buf.Bytes())); err != nil {
		t.Fatal(err)
	}
	db.Close()
	if _, err := ApplyStaged(dir); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(filepath.Join(dir, notifyName)); string(b) != `{"n":3}` {
		t.Errorf("notify.json: %s", b)
	}
}

func list(t *testing.T, b []byte) string {
	gz, err := gzip.NewReader(bytes.NewReader(b))
	if err != nil {
		t.Fatal(err)
	}
	tr := tar.NewReader(gz)
	var n []string
	for {
		h, err := tr.Next()
		if err != nil {
			break
		}
		n = append(n, h.Name)
	}
	return strings.Join(n, " ")
}

func targz(files map[string]string) []byte {
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for n, c := range files {
		tw.WriteHeader(&tar.Header{Name: n, Mode: 0o600, Size: int64(len(c)), Typeflag: tar.TypeReg})
		tw.Write([]byte(c))
	}
	tw.Close()
	gz.Close()
	return buf.Bytes()
}

func TestStageRejects(t *testing.T) {
	dir := t.TempDir()
	db := open(t, dir)
	defer db.Close()
	m := &Manager{Store: db, DataDir: dir}
	man := `{"app":"nodusDNS","format":1}`
	for name, data := range map[string][]byte{
		"not gzip":         []byte("hello"),
		"without manifest": targz(map[string]string{dbName: "x"}),
		"fake db":          targz(map[string]string{"manifest.json": man, dbName: "not sqlite"}),
		"other app":        targz(map[string]string{"manifest.json": `{"app":"other"}`, dbName: "x"}),
		"newer":            targz(map[string]string{"manifest.json": `{"app":"nodusDNS","format":9}`, dbName: "x"}),
	} {
		if _, err := m.Stage(bytes.NewReader(data)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := os.Stat(filepath.Join(dir, "restore")); err == nil {
		t.Error("nothing to restore after an error")
	}
}

func TestAllowed(t *testing.T) {
	for _, n := range []string{"../x", "/etc/passwd", "acme/../../x", "tls/", "acme/.hidden", "other/file", "acme/sub/x"} {
		if _, ok := allowed(n); ok {
			t.Errorf("%s accepted", n)
		}
	}
	for _, n := range []string{"manifest.json", "./nodusdns.db", "acme/secrets.json", "tls/privkey.pem", "notify.json"} {
		if _, ok := allowed(n); !ok {
			t.Errorf("%s refused", n)
		}
	}
}

func TestAutoKeepsSeven(t *testing.T) {
	dir := t.TempDir()
	db := open(t, dir)
	defer db.Close()
	m := &Manager{Store: db, DataDir: dir}
	os.MkdirAll(m.dir(), 0o700)
	for i := 0; i < 9; i++ {
		os.WriteFile(filepath.Join(m.dir(), autoPrefix+"2025110"+string(rune('1'+i%9))+"-000000.tar.gz"), []byte("x"), 0o600)
	}
	if _, err := m.Auto(""); err != nil {
		t.Fatal(err)
	}
	fs := m.List()
	if len(fs) != keepAuto {
		t.Fatalf("copies: %d", len(fs))
	}
	if fs[0].Note != "" || !strings.HasPrefix(fs[0].Name, autoPrefix+"2026") || fs[len(fs)-1].Name != autoPrefix+"20251104-000000.tar.gz" {
		t.Errorf("order/cleanup: %v", fs)
	}
	if st, _ := os.Stat(m.dir()); st.Mode().Perm() != 0o700 {
		t.Errorf("folder permissions: %o", st.Mode().Perm())
	}
	if _, err := m.Open("../nodusdns.db"); err == nil {
		t.Error("Open outside the list")
	}
}

// The limit is on the whole backup too, not only on each file.
func TestStageTotal(t *testing.T) {
	st := open(t, t.TempDir())
	dir := t.TempDir()
	m := &Manager{Store: st, DataDir: dir}
	old := maxTotal
	maxTotal = 1 << 20
	t.Cleanup(func() { maxTotal = old })
	big := map[string]string{"manifest.json": "{}"}
	for i := range 4 {
		big[fmt.Sprintf("tls/%d", i)] = strings.Repeat("0", 300<<10) // each one is allowed
	}
	many := map[string]string{}
	for i := range maxEntries + 1 {
		many[fmt.Sprintf("tls/%d", i)] = ""
	}
	for name, files := range map[string]map[string]string{"size": big, "number": many} {
		_, err := m.Stage(bytes.NewReader(targz(files)))
		if err == nil || !strings.Contains(err.Error(), "once unpacked") {
			t.Errorf("%s: %v", name, err)
		}
	}
	if ents, _ := os.ReadDir(dir); len(ents) > 0 {
		t.Errorf("left on disk: %v", ents)
	}
}
