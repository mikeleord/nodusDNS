package notify

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"nodusdns/internal/secret"
)

// With Box the secret fields are saved encrypted and read back in plain text; with
// another key they come back empty, the other fields stay.
func TestNotifySecrets(t *testing.T) {
	path := filepath.Join(t.TempDir(), "notify.json")
	box, _ := secret.New(bytes.Repeat([]byte{1}, 32))
	n := New(path)
	n.Box = box
	c := Conf{Ntfy: Channel{On: true, URL: "https://ntfy.sh/topic-x7k2", Token: "tk"},
		Webhook: Channel{On: true, URL: "https://hook.example/abc", Token: "wh"}}
	if err := n.Save(c); err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(path)
	for _, s := range []string{"topic-x7k2", "hook.example", `"tk"`, `"wh"`} {
		if strings.Contains(string(raw), s) {
			t.Errorf("plain-text file: %s", s)
		}
	}
	if got := n.Conf(); got.Ntfy != c.Ntfy || got.Webhook != c.Webhook {
		t.Errorf("read again %+v", got)
	}
	// save with empty token: the previous one stays
	c.Ntfy.Token = ""
	if err := n.Save(c); err != nil {
		t.Fatal(err)
	}
	if n.Conf().Ntfy.Token != "tk" {
		t.Error("token lost when saving")
	}
	// another key: the secret fields do not open and come back empty
	other, _ := secret.New(bytes.Repeat([]byte{2}, 32))
	m := New(path)
	m.Box = other
	got := m.Conf()
	if got.Ntfy.URL != "" || got.Ntfy.Token != "" || !got.Ntfy.On {
		t.Errorf("with another key: %+v", got.Ntfy)
	}
	// without Box a plain-text file is read as it is
	plain := filepath.Join(t.TempDir(), "notify.json")
	os.WriteFile(plain, []byte(`{"telegram":{"on":true,"token":"1:a","chat":"9"}}`), 0o600)
	p := New(plain)
	if p.Conf().Telegram.Token != "1:a" || p.PlainFields() != 1 {
		t.Error("plain-text file not read")
	}
	p.Box = box
	if k, err := p.SealFile(); err != nil || k != 1 || p.PlainFields() != 0 || p.Conf().Telegram.Token != "1:a" {
		t.Errorf("SealFile: %d %v", k, err)
	}
}
