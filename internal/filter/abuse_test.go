package filter

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestAbuse(t *testing.T) {
	m, _ := newTest(t)
	m.RunDir, m.DnsdistRun = t.TempDir(), t.TempDir()
	read := func() string { b, _ := os.ReadFile(filepath.Join(m.dir, abuseFile)); return string(b) }
	if err := m.writeACL(); err != nil || strings.Contains(read(), "\non=") {
		t.Fatalf("off at the start: %v %s", err, read())
	}
	if err := m.SetAbuseOn(true); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(read(), "\nper_id=1\n") {
		t.Errorf("per_id:\n%s", read())
	}
	if !strings.Contains(read(), "\ncrowdsec=0\n") || !strings.Contains(read(), "\nrepeat=2\nlong=86400\n") {
		t.Errorf("second level:\n%s", read())
	}
	m.CrowdSecOn = func() bool { return true }
	if err := m.WriteACL(); err != nil || !strings.Contains(read(), "\ncrowdsec=1\n") {
		t.Errorf("CrowdSec on: %v\n%s", err, read())
	}
	m.CrowdSecOn = nil
	if !m.Abuse().IDs {
		t.Error("for whoever uses an ID the block must apply by default")
	}
	for _, w := range []string{"\non=1\n", "\nqueries=100\n", "\nduration=600\n", "\nnever=127.0.0.0/8\n", "\nnever=192.168.0.0/16\n",
		"\nid_queries=300\n", "\nid_nxdomain=50\n", "\nid_servfail=50\n"} {
		if !strings.Contains(read(), w) {
			t.Errorf("missing %q in:\n%s", w, read())
		}
	}
	// a network added to the own ones is no longer blocked
	if _, err := m.SetACL("10.0.0.0/8 198.51.100.7"); err != nil || !strings.Contains(read(), "\nnever=198.51.100.7/32\n") {
		t.Errorf("%v\n%s", err, read())
	}
	a := Abuse{QPS: 50, Minutes: 5, Own: true}
	if err := m.SetAbuse(a, "203.0.113.0/24"); err != nil {
		t.Fatal(err)
	}
	if s := read(); strings.Contains(s, "never=10.0.0.0/8") || !strings.Contains(s, "never=203.0.113.0/24") || !strings.Contains(s, "never=127.0.0.0/8") || !strings.Contains(s, "\nnxdomain=0\n") {
		t.Error(s)
	}
	if !strings.Contains(read(), "\nid_queries=0\nid_nxdomain=0\nid_servfail=0\n") || !strings.Contains(read(), "\nper_id=0\n") {
		t.Errorf("option for IDs off:\n%s", read())
	}
	if got := m.Abuse(); !got.On || got.QPS != 50 || got.NX != 0 || got.Minutes != 5 || !got.Own || got.IDs {
		t.Errorf("%+v", got)
	}
	for _, x := range []Abuse{{Minutes: 5}, {QPS: 1}, {QPS: -1, NX: 5, Minutes: 5}, {QPS: 99999, Minutes: 5}, {QPS: 1, Minutes: 5, IDQPS: -1}, {QPS: 1, Minutes: 5, IDNX: 10001},
		{QPS: 1, Minutes: 5, Repeat: 1, LongHours: 24}, {QPS: 1, Minutes: 5, Repeat: 2, LongHours: 721}} {
		if m.SetAbuse(x, "") == nil {
			t.Errorf("accepted %+v", x)
		}
	}
	if m.SetAbuse(a, "0.0.0.0/0") == nil {
		t.Error("a huge network accepted")
	}

	if _, ok := m.Blocked(); ok {
		t.Error("without a file there is no list")
	}
	now := time.Now().Unix()
	os.WriteFile(filepath.Join(m.DnsdistRun, blockedFile), []byte(fmt.Sprintf("203.0.113.9/32 %d 1 queries\n2001:db8::/64 %d 0 nxdomain\n203.0.113.8/32 %d 1 queries\n<b> 1 1 x\n", now+90, now+200, now-1)), 0o644)
	l, ok := m.Blocked()
	if !ok || len(l) != 2 || l[0].Net != "2001:db8::/64" || l[1].Name() != "203.0.113.9" || !l[1].Full || l[1].Left() != 2 {
		t.Errorf("%v %+v", ok, l)
	}
	m.Unblock("203.0.113.9/32")
	m.Unblock("203.0.113.9/32")
	m.Unblock("2001:db8::/64")
	b, _ := os.ReadFile(filepath.Join(m.RunDir, freeFile))
	if strings.Count(string(b), "\n") != 2 {
		t.Errorf("unblock.txt: %s", b)
	}
	if m.Unblock("x\n1.1.1.1/32 5") == nil {
		t.Error("invalid address accepted")
	}
}
