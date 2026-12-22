package deploy

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// Many close changes from the panel must not stop the .path units:
// with the default systemd limit 6 starts in 10 seconds are enough.
func TestUnitsNoStartLimit(t *testing.T) {
	for _, u := range []string{"recursor", "tls", "listen"} {
		b, err := os.ReadFile("nodusdns-" + u + ".service")
		if err != nil {
			t.Fatal(err)
		}
		unit, _, _ := strings.Cut(string(b), "[Service]")
		if !strings.Contains(unit, "\nStartLimitIntervalSec=0\n") {
			t.Errorf("nodusdns-%s.service: StartLimitIntervalSec=0 missing in [Unit]", u)
		}
	}
}

// A change written while the script reloads the Recursor is not lost.
func TestRecursorReloadAgain(t *testing.T) {
	dir := t.TempDir()
	b, err := os.ReadFile("recursor-reload.sh")
	if err != nil {
		t.Fatal(err)
	}
	s := strings.ReplaceAll(string(b), "/var/lib/nodusdns/recursor", dir)
	s = strings.ReplaceAll(s, "/run/nodusdns-recursor-options.sum", filepath.Join(dir, "sum"))
	write := func(name, body string) {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	write("script", s)
	write("reload", "before\n")
	// fake rec_control: at the first reload-zones the panel is still writing
	write("rec_control", `#!/bin/sh
echo "$*" >> "`+dir+`/calls"
if [ "$1" = reload-zones ] && [ ! -f "`+dir+`/already" ]; then
  touch "`+dir+`/already"
  echo second > "`+dir+`/r.tmp"; mv "`+dir+`/r.tmp" "`+dir+`/reload"
fi
`)
	cmd := exec.Command("sh", filepath.Join(dir, "script"))
	cmd.Env = append(os.Environ(), "PATH="+dir+":"+os.Getenv("PATH"))
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	c, _ := os.ReadFile(filepath.Join(dir, "calls"))
	if n := strings.Count(string(c), "reload-zones"); n != 2 {
		t.Fatalf("reload-zones called %d times, want 2:\n%s", n, c)
	}
	if !strings.Contains(string(c), "wipe-cache second$") {
		t.Fatalf("cache of the second change not flushed:\n%s", c)
	}
}

// With two paths, one of which is usually missing, systemd 259 loses the
// changes made with a rename: each .path watches a single file.
func TestPathUnitsOneFile(t *testing.T) {
	units, _ := filepath.Glob("*.path")
	if len(units) == 0 {
		t.Fatal("no .path unit")
	}
	for _, u := range units {
		b, err := os.ReadFile(u)
		if err != nil {
			t.Fatal(err)
		}
		if n := strings.Count(string(b), "\nPath"); n != 1 {
			t.Errorf("%s: %d paths, want 1", u, n)
		}
	}
}
