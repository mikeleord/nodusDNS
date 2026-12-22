package listen

import (
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestFormatParse(t *testing.T) {
	c := Conf{Addrs: []string{"10.0.0.2", "fd00::2"}, DNS: 53, DoT: 853, HTTP: 80, HTTPS: 443}
	got, err := Parse(c.Format())
	if err != nil || !got.Equal(c) {
		t.Fatalf("%+v %v", got, err)
	}
	c.DoQ, c.DoH3, c.DNSCrypt, c.Off = 8853, 8443, 5555, []string{DoQ, DoT}
	if got, err := Parse(c.Format()); err != nil || !got.Equal(c) || got.On(DoQ) || !got.On(DoH) || got.DoH3 != 8443 || got.DNSCrypt != 5555 {
		t.Fatalf("%+v %v", got, err)
	}
	// a file from rc1: DoQ and DoH3 on the nearby ports, DNSCrypt off
	if got, err := Parse("dns=53\ndot=853\nhttp=80\nhttps=443\n"); err != nil || got.DoQ != 853 || got.DoH3 != 443 || got.On(DNSCrypt) || !got.On(DoT) {
		t.Fatalf("%+v %v", got, err)
	}
	for _, bad := range []string{"dns=53\nfoo=1\n", "off=dns\n", "dns=x\n"} {
		if _, err := Parse(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestCheck(t *testing.T) {
	local := []netip.Addr{netip.MustParseAddr("10.0.0.2")}
	ok := Conf{DNS: 53, DoT: 853, HTTP: 80, HTTPS: 443}
	if err := ok.Check(local); err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]Conf{
		"duplicate tcp": {DNS: 53, DoT: 853, HTTP: 853, HTTPS: 443},
		"duplicate udp": {DNS: 443, DoT: 853, HTTP: 80, HTTPS: 443},
		"reserved":      {DNS: 5300, DoT: 853, HTTP: 80, HTTPS: 443},
		"zero":          {DNS: 0, DoT: 853, HTTP: 80, HTTPS: 443},
		"too high":      {DNS: 53, DoT: 70000, HTTP: 80, HTTPS: 443},
		"ip not ours":   {Addrs: []string{"10.9.9.9"}, DNS: 53, DoT: 853, HTTP: 80, HTTPS: 443},
	} {
		if c.Check(local) == nil {
			t.Errorf("%s accepted", name)
		}
	}
	// a protocol turned off does not take its port
	if err := (Conf{DNS: 53, DoT: 853, HTTP: 853, HTTPS: 443, Off: []string{DoT}}).Check(local); err != nil {
		t.Error(err)
	}
	if err := (Conf{DNS: 53, DoT: 853, HTTP: 80, HTTPS: 443, DNSCrypt: 443}).Check(local); err == nil {
		t.Error("DNSCrypt on the panel port accepted")
	}
	c := ok
	c.Addrs = []string{"10.0.0.2", "::"}
	if err := c.Check(local); err != nil {
		t.Error(err)
	}
	if a, err := ParseAddrs("10.0.0.2, [fd00::1] 10.0.0.2"); err != nil || len(a) != 2 || a[1] != "fd00::1" {
		t.Errorf("%v %v", a, err)
	}
	if _, err := ParseAddrs("fe80::1%eth0"); err == nil {
		t.Error("zone accepted")
	}
}

func TestCheckFree(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	busy := l.Addr().(*net.TCPAddr).Port
	old := Conf{Addrs: []string{"127.0.0.1"}, DNS: 15353, DoT: 15853, HTTP: 18080, HTTPS: 18443}
	c := old
	c.HTTP = busy
	if err := CheckFree(old, c); err == nil || !strings.Contains(err.Error(), "already taken") {
		t.Errorf("busy port not seen: %v", err)
	}
	c = old
	c.DNS = 0
	c.DNS = freePort(t)
	if err := CheckFree(old, c); err != nil {
		t.Errorf("free port: %v", err)
	}
}

func freePort(t *testing.T) int {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().(*net.TCPAddr).Port
}

func TestPendingConfirmRevert(t *testing.T) {
	dir := t.TempDir()
	prev := Conf{DNS: 53, DoT: 853, HTTP: 80, HTTPS: 443}
	next := prev
	next.DNS = 5353
	if err := Request(dir, prev, next, true); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(filepath.Join(dir, "listen.new"))
	if got, _ := Parse(string(b)); !got.Equal(next) {
		t.Fatalf("listen.new: %s", b)
	}
	p, ok := GetPending(dir)
	if !ok || !p.Prev.Equal(prev) || !p.Next.Equal(next) || time.Until(p.Deadline) < 2*time.Minute {
		t.Fatalf("on trial: %+v %v", p, ok)
	}
	if err := Revert(dir); err != nil {
		t.Fatal(err)
	}
	b, _ = os.ReadFile(filepath.Join(dir, "listen.new"))
	if got, _ := Parse(string(b)); !got.Equal(prev) {
		t.Fatalf("after cancelling listen.new: %s", b)
	}
	if _, ok := GetPending(dir); ok {
		t.Error("change still on trial")
	}
	Request(dir, prev, next, true)
	if Confirm(dir) != nil {
		t.Fatal("confirmation")
	}
	if _, ok := GetPending(dir); ok {
		t.Error("still on trial after the confirmation")
	}
}
