package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"nodusdns/internal/backup"
	"nodusdns/internal/certs"
	"nodusdns/internal/notify"
	"nodusdns/internal/secret"
	"nodusdns/internal/store"
)

// At start the plain-text credentials are encrypted, after a full backup:
// in the database, in notify.json and in acme/secrets.json.
func TestSealSecretsAtStart(t *testing.T) {
	dir := t.TempDir()
	db, err := store.Open(filepath.Join(dir, "nodusdns.db"), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	db.SetSetting("crowdsec_key", "bouncer-key")
	notifyPath := filepath.Join(dir, "notify.json")
	os.WriteFile(notifyPath, []byte(`{"ntfy":{"on":true,"url":"https://ntfy.sh/topic-secret","token":"tk-ntfy"},`+
		`"telegram":{"on":true,"token":"123:bot","chat":"42"},"email":{"on":false,"host":"smtp.example","user":"u","password":"pw-smtp"}}`), 0o600)
	cm, err := certs.New(db, dir, filepath.Join(dir, "live.pem"), "")
	if err != nil {
		t.Fatal(err)
	}
	os.WriteFile(filepath.Join(dir, "acme", "secrets.json"),
		[]byte(`{"cloudflare":{"token":"cf-token"},"ovh":{"endpoint":"ovh-eu","app_key":"ak","app_secret":"as","consumer_key":"ck"}}`), 0o600)

	bm := &backup.Manager{Store: db, DataDir: dir}
	box, _ := secret.New(bytes.Repeat([]byte{3}, 32))
	db.UseSecrets(box)
	nt := notify.New(notifyPath)
	nt.Box, cm.Box = box, box
	sealSecrets(db, bm, nt, cm)
	if n, _ := db.PlainSecrets(); n != 0 {
		t.Errorf("database: %d still in plain text", n)
	}
	if n := nt.PlainFields(); n != 0 {
		t.Errorf("notify.json: %d still in plain text", n)
	}
	if n := cm.PlainSecrets(); n != 0 {
		t.Errorf("secrets.json: %d still in plain text", n)
	}
	raw, _ := os.ReadFile(notifyPath)
	for _, s := range []string{"topic-secret", "tk-ntfy", "123:bot", "pw-smtp"} {
		if strings.Contains(string(raw), s) {
			t.Errorf("notify.json still contains %q", s)
		}
	}
	if !strings.Contains(string(raw), `"chat": "42"`) || !strings.Contains(string(raw), "smtp.example") {
		t.Errorf("notify.json: non-secret fields lost: %s", raw)
	}
	raw, _ = os.ReadFile(filepath.Join(dir, "acme", "secrets.json"))
	for _, s := range []string{"cf-token", `"as"`, `"ck"`} {
		if strings.Contains(string(raw), s) {
			t.Errorf("secrets.json still contains %s", s)
		}
	}
	if !strings.Contains(string(raw), `"ak"`) || !strings.Contains(string(raw), "ovh-eu") {
		t.Errorf("secrets.json: non-secret fields encrypted: %s", raw)
	}

	fs := bm.List()
	if len(fs) != 1 || !strings.Contains(fs[0].Name, "before-encryption") {
		t.Fatalf("backup before: %+v", fs)
	}
	// the earlier backup has the files as they were, to be able to go back
	files := tarFiles(t, filepath.Join(dir, "backups", fs[0].Name))
	if !strings.Contains(files["notify.json"], "tk-ntfy") || !strings.Contains(files["acme/secrets.json"], "cf-token") {
		t.Errorf("backup before without the plain-text files: %v", keys(files))
	}

	sealSecrets(db, bm, nt, cm) // nothing to do: no extra backup
	if len(bm.List()) != 1 {
		t.Error("backup redone with nothing to encrypt")
	}
	if db.Setting("crowdsec_key", "") != "bouncer-key" {
		t.Error("key not read after the encryption")
	}
	c := nt.Conf()
	if c.Ntfy.URL != "https://ntfy.sh/topic-secret" || c.Ntfy.Token != "tk-ntfy" || c.Telegram.Token != "123:bot" || c.Email.Password != "pw-smtp" {
		t.Errorf("notify.json not read after the encryption: %+v", c)
	}
	if s := cm.Secrets("ovh"); s["app_secret"] != "as" || s["consumer_key"] != "ck" || s["app_key"] != "ak" {
		t.Errorf("secrets.json not read after the encryption: %v", s)
	}
}

func tarFiles(t *testing.T, path string) map[string]string {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		t.Fatal(err)
	}
	tr := tar.NewReader(gz)
	out := map[string]string{}
	for {
		h, err := tr.Next()
		if err == io.EOF {
			return out
		}
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(tr)
		out[h.Name] = string(b)
	}
}

func keys(m map[string]string) []string {
	var k []string
	for n := range m {
		k = append(k, n)
	}
	return k
}
