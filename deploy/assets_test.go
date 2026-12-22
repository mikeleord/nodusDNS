package deploy

import (
	"os"
	"path/filepath"
	"testing"
)

func TestExport(t *testing.T) {
	dir := t.TempDir()
	names, err := Export(dir)
	if err != nil || len(names) != 21 {
		t.Fatalf("%v %v", err, names)
	}
	for _, f := range []string{"tls-reload.sh", "crowdsec/nodusdns-allowlist.sh"} {
		st, err := os.Stat(filepath.Join(dir, f))
		if err != nil || st.Mode().Perm() != 0o755 {
			t.Fatalf("%s not executable: %v", f, err)
		}
	}
	if b, _ := os.ReadFile(filepath.Join(dir, "nodusdns.service")); len(b) == 0 {
		t.Fatal("empty unit")
	}
}
