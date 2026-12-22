package filter

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"nodusdns/internal/store"
)

func TestParseACL(t *testing.T) {
	nets, pub, err := ParseACL("192.168.1.0/24\n10.8.0.5, 192.168.1.7/24; fd00::/8\n203.0.113.0/24")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(nets, " ") != "192.168.1.0/24 10.8.0.5/32 fd00::/8 203.0.113.0/24" {
		t.Errorf("networks: %v", nets)
	}
	if len(pub) != 1 || pub[0] != "203.0.113.0/24" {
		t.Errorf("public: %v", pub)
	}
	for _, bad := range []string{"0.0.0.0/0", "::/0", "1.0.0.0/4", "2000::/3", "hello", "10.0.0.0/33", "fe80::1%eth0", "::ffff:10.0.0.0/104", ""} {
		if _, _, err := ParseACL(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestSetACLWritesFile(t *testing.T) {
	dir := t.TempDir()
	st, err := store.Open(filepath.Join(dir, "t.db"), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	m, err := New(st, dir, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := m.SetACL("192.168.5.0/24"); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(filepath.Join(dir, "acl.txt"))
	for _, want := range []string{"\n127.0.0.0/8\n", "\n::1/128\n", "\n192.168.5.0/24\n"} {
		if !strings.Contains(string(b), want) {
			t.Errorf("acl.txt without %q:\n%s", want, b)
		}
	}
	if strings.Contains(string(b), "10.0.0.0/8") {
		t.Error("the default networks remain")
	}
	if _, err := m.SetACL("0.0.0.0/0"); err == nil {
		t.Error("0.0.0.0/0 accepted")
	}
	if got := m.ACL(); len(got) != 1 || got[0] != "192.168.5.0/24" {
		t.Errorf("after an error the list changed: %v", got)
	}
	m.SetCrypt(CryptAll)
	if m.SetPublicQPS(1) == nil || m.SetPublicQPS(300) != nil {
		t.Error("query limit")
	}
	if b, _ := os.ReadFile(filepath.Join(dir, "acl.txt")); !strings.Contains(string(b), "\n# encrypted-open=1\n") || !strings.Contains(string(b), "\n# encrypted-limit=300\n") || strings.Contains(string(b), "0.0.0.0/0") {
		t.Errorf("encrypted open:\n%s", b)
	}
	// "only the devices with an ID": the limit for whoever has no ID stays
	m.SetCrypt(CryptDevices)
	if b, _ := os.ReadFile(filepath.Join(dir, "acl.txt")); !strings.Contains(string(b), "\n# encrypted-devices=1\n") ||
		!strings.Contains(string(b), "\n# encrypted-limit=300\n") || strings.Contains(string(b), "encrypted-open") {
		t.Errorf("only devices with an ID:\n%s", b)
	}
	if m.IDQPS() != IDQPSDefault || m.SetIDQPS(-1) == nil || m.SetIDQPS(IDQPSMax+1) == nil || m.SetIDQPS(0) != nil || m.IDQPS() != 0 {
		t.Error("limit per ID")
	}
	if b, _ := os.ReadFile(filepath.Join(dir, "acl.txt")); !strings.Contains(string(b), "\n# id-limit=0\n") {
		t.Errorf("acl.txt without id-limit:\n%s", b)
	}
	m.SetCrypt(CryptClosed)
	if b, _ := os.ReadFile(filepath.Join(dir, "acl.txt")); strings.Contains(string(b), "encrypted-open") {
		t.Errorf("encrypted still open:\n%s", b)
	}
	if _, err := m.SetACL(" "); err != nil || len(m.ACL()) != len(ACLDefault) {
		t.Errorf("empty does not go back to the default: %v %v", err, m.ACL())
	}
}

func TestProxies(t *testing.T) {
	dir := t.TempDir()
	st, err := store.Open(filepath.Join(dir, "t.db"), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	m, err := New(st, dir, 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := m.SetProxies(ProxyTCP, "203.0.113.5 2001:db8::/64"); err != nil {
		t.Fatal(err)
	}
	acl := func() string { b, _ := os.ReadFile(filepath.Join(dir, "acl.txt")); return string(b) }
	if !strings.Contains(acl(), "\n# proxy=203.0.113.5/32\n# proxy=2001:db8::/64\n") {
		t.Errorf("acl.txt:\n%s", acl())
	}
	allow := func() string { b, _ := os.ReadFile(filepath.Join(dir, AllowlistFile)); return string(b) }
	if a := allow(); !strings.Contains(a, "\n203.0.113.5/32\n") || !strings.Contains(a, "\n2001:db8::/64\n") || !strings.HasPrefix(a, "# ") {
		t.Errorf("allowlist:\n%s", a)
	}
	// rewritten only if it changes: a .path unit watches it
	st1, _ := os.Stat(filepath.Join(dir, AllowlistFile))
	time.Sleep(20 * time.Millisecond)
	m.WriteACL()
	if st2, _ := os.Stat(filepath.Join(dir, AllowlistFile)); !st2.ModTime().Equal(st1.ModTime()) {
		t.Error("allowlist rewritten without changes")
	}
	for _, bad := range []string{"127.0.0.1", "::1", "10.0.0.0/8", "bogus"} {
		if m.SetProxies(ProxyTCP, bad) == nil {
			t.Errorf("PROXY protocol from %s accepted", bad)
		}
	}
	if err := m.SetProxies(ProxyHTTP, "127.0.0.1"); err != nil {
		t.Errorf("reverse proxy on this machine: %v", err)
	}
	if m.SetProxies(ProxyHTTP, "10.0.0.0/8") == nil {
		t.Error("network too wide accepted")
	}
	if m.SetProxies(ProxyTCP, "") != nil || strings.Contains(acl(), "proxy=") {
		t.Errorf("list not emptied:\n%s", acl())
	}
}
