package deploy

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// The scripts of root work in folders of the nodusdns user: whatever is read or
// written there goes through setpriv, never directly. Here setpriv is a stand-in
// that notes the command and runs it.
func scriptEnv(t *testing.T, script string) (dir string, run func() string) {
	t.Helper()
	dir = t.TempDir()
	b, err := os.ReadFile(script)
	if err != nil {
		t.Fatal(err)
	}
	s := strings.NewReplacer("/var/lib/nodusdns", dir+"/data", "/etc/nodusdns/tls", dir+"/etc", "-p /run", "-p "+dir,
		"-o root -g _dnsdist", "", "-o root -g root", "").Replace(string(b))
	for _, d := range []string{"data/tls", "etc", "bin"} {
		if err := os.MkdirAll(filepath.Join(dir, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	put := func(name, body string) {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	put(script, s)
	put("tls-reload.sh", "#!/bin/sh\n")
	if script == "tls-reload.sh" {
		put(script, s)
	}
	put("bin/setpriv", "#!/bin/bash\necho \"$*\" >>"+dir+"/calls\nwhile [ \"$1\" != -- ]; do shift; done\nshift\nexec \"$@\"\n")
	for _, c := range []string{"systemctl", "dnsdist", "dig", "curl"} {
		put("bin/"+c, "#!/bin/sh\n[ ! -e "+dir+"/fail-"+c+" ]\n")
	}
	return dir, func() string {
		cmd := exec.Command("bash", filepath.Join(dir, script))
		cmd.Env = append(os.Environ(), "PATH="+dir+"/bin:"+os.Getenv("PATH"))
		out, _ := cmd.CombinedOutput()
		return string(out)
	}
}

func TestListenApply(t *testing.T) {
	dir, run := scriptEnv(t, "listen-apply.sh")
	file := func(n string) string { b, _ := os.ReadFile(filepath.Join(dir, "data", n)); return string(b) }
	ask := func(s string) { os.WriteFile(filepath.Join(dir, "data/listen.new"), []byte(s), 0o644) }
	first, second := "dns=53\ndot=853\nhttp=80\nhttps=443\n", "dns=5353\ndot=853\nhttp=80\nhttps=443\n"
	ask(first)
	if out := run(); file("listen.conf") != first || !strings.Contains(file("listen.status"), "state=ok") {
		t.Fatalf("not applied: %s", out)
	}
	ask(second)
	if out := run(); file("listen.conf") != second || file("listen.prev") != first {
		t.Fatalf("second change: %s", out)
	}
	// dnsdist refuses: back to the ports of before
	os.WriteFile(filepath.Join(dir, "fail-dnsdist"), nil, 0o644)
	ask(first)
	if out := run(); file("listen.conf") != second || !strings.Contains(file("listen.status"), "reason=config") {
		t.Fatalf("no rollback: %s", out)
	}
	ask("dns=53\nevil\n")
	if out := run(); file("listen.conf") != second || file("listen.new") != "" || !strings.Contains(file("listen.status"), "reason=format") {
		t.Fatalf("wrong file accepted: %s", out)
	}
	left, _ := filepath.Glob(filepath.Join(dir, "tmp.*"))
	if len(left) != 0 {
		t.Errorf("temporary folders left: %v", left)
	}
	calls, _ := os.ReadFile(filepath.Join(dir, "calls"))
	for _, l := range strings.Split(strings.TrimSpace(string(calls)), "\n") {
		if strings.HasPrefix(l, "-") && !strings.HasPrefix(l, "--reuid=nodusdns --regid=nodusdns --clear-groups --no-new-privs -- ") {
			t.Errorf("setpriv %s", l)
		}
	}
}

func TestTLSReload(t *testing.T) {
	if _, err := exec.LookPath("openssl"); err != nil {
		t.Skip("openssl missing")
	}
	dir, run := scriptEnv(t, "tls-reload.sh")
	cert := func(name string) {
		cmd := exec.Command("openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-days", "2",
			"-subj", "/CN="+name, "-keyout", dir+"/data/tls/privkey.pem", "-out", dir+"/data/tls/fullchain.pem")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("%v: %s", err, out)
		}
	}
	same := func(n string) bool {
		a, _ := os.ReadFile(filepath.Join(dir, "data/tls", n))
		b, _ := os.ReadFile(filepath.Join(dir, "etc", n))
		return len(a) > 0 && string(a) == string(b)
	}
	cert("one.example")
	if out := run(); !same("fullchain.pem") || !same("privkey.pem") {
		t.Fatalf("not installed: %s", out)
	}
	// DNSCrypt keys too
	os.MkdirAll(filepath.Join(dir, "data/dnscrypt"), 0o755)
	for _, f := range []string{"provider", "1.cert", "1.key", "2.cert", "2.key"} {
		os.WriteFile(filepath.Join(dir, "data/dnscrypt", f), []byte(f), 0o600)
	}
	cert("two.example")
	if out := run(); !same("fullchain.pem") {
		t.Fatalf("not renewed: %s", out)
	}
	if b, _ := os.ReadFile(filepath.Join(dir, "etc/dnscrypt/2.key")); string(b) != "2.key" {
		t.Error("DNSCrypt keys not installed")
	}
	// a key that is not the one of the certificate is refused
	old, _ := os.ReadFile(filepath.Join(dir, "etc/privkey.pem"))
	key, _ := os.ReadFile(filepath.Join(dir, "data/tls/privkey.pem"))
	cert("three.example")
	os.WriteFile(filepath.Join(dir, "data/tls/privkey.pem"), key, 0o600)
	run()
	if now, _ := os.ReadFile(filepath.Join(dir, "etc/privkey.pem")); string(now) != string(old) {
		t.Error("wrong key installed")
	}
}
