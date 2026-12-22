package filter

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"nodusdns/internal/store"
)

func TestDDNS(t *testing.T) {
	m, st := newTest(t)
	ips, fail := []string{"79.1.2.3"}, false
	m.Resolve = func(_ context.Context, n string) ([]string, error) {
		if fail {
			return nil, errors.New("nxdomain")
		}
		return ips, nil
	}
	changes := 0
	m.NetsChanged = func() error { changes++; return nil }
	acl := func() string { b, _ := os.ReadFile(filepath.Join(m.dir, "acl.txt")); return string(b) }

	d, failed, err := m.AddDDNS(t.Context(), " Home.DynDNS.org. ", store.LabelHome)
	if err != nil || failed != "" || d.Name != "home.dyndns.org" || d.Nets != "79.1.2.3/32" {
		t.Fatalf("%+v %q %v", d, failed, err)
	}
	if !strings.Contains(acl(), "\n79.1.2.3/32\n") || changes != 1 {
		t.Errorf("acl: %s", acl())
	}
	// the same network goes into the CrowdSec allowlist too
	allow := func() string { b, _ := os.ReadFile(filepath.Join(m.dir, AllowlistFile)); return string(b) }
	if !strings.Contains(allow(), "\n79.1.2.3/32\n") || !strings.Contains(allow(), "\n127.0.0.0/8\n") {
		t.Errorf("allowlist: %s", allow())
	}
	// the address changes: the old one leaves at once
	ips = []string{"79.9.9.9", "2001:db8:1:2:3::4", "::ffff:79.9.9.9"}
	if err := m.RefreshDDNS(t.Context()); err != nil {
		t.Fatal(err)
	}
	if s := acl(); strings.Contains(s, "79.1.2.3") || !strings.Contains(s, "\n79.9.9.9/32\n") || !strings.Contains(s, "\n2001:db8:1:2::/64\n") {
		t.Errorf("acl after the change: %s", s)
	}
	// no answer: it still applies for a day, then no more
	fail = true
	m.RefreshDDNS(t.Context())
	if bad, n := m.DDNSBad(); len(bad) != 1 || n != 1 || !strings.Contains(acl(), "79.9.9.9/32") {
		t.Errorf("%v %d %s", bad, n, acl())
	}
	l, _ := st.DDNS()
	l[0].Seen = time.Now().Add(-25 * time.Hour)
	st.SetDDNSResult(l[0])
	m.RefreshDDNS(t.Context())
	if strings.Contains(acl(), "79.9.9.9") {
		t.Error("address kept for more than a day")
	}
	// a site with many addresses, or a useless address, opens nothing
	fail = false
	for _, x := range [][]string{{"1.1.1.1", "1.1.1.2", "1.1.1.3", "1.1.1.4", "1.1.1.5"}, {"0.0.0.0"}, {"127.0.0.1", "::1"}} {
		ips = x
		m.RefreshDDNS(t.Context())
		if l, _ := st.DDNS(); l[0].Nets != "" || l[0].Error == "" {
			t.Errorf("%v: %+v", x, l[0])
		}
	}
	for _, n := range []string{"", "home", "1.2.3.4", "a b.it"} {
		if _, _, err := m.AddDDNS(t.Context(), n, store.LabelHome); err == nil {
			t.Errorf("accepted %q", n)
		}
	}
	if _, _, err := m.AddDDNS(t.Context(), "x.example", 99); err == nil {
		t.Error("non-existent label accepted")
	}
	// label removed: like the devices, the name moves to Guests
	ips = []string{"79.5.5.5"}
	id, _ := st.SaveLabel(store.Label{Name: "Office"})
	if _, _, err := m.AddDDNS(t.Context(), "office.example", id); err != nil {
		t.Fatal(err)
	}
	st.DeleteLabel(id)
	if n, _ := st.DDNSNets(store.LabelGuest); len(n) != 1 {
		t.Errorf("after removing the label: %v", n)
	}
	m.DeleteDDNS("office.example")
	m.DeleteDDNS("home.dyndns.org")
	if strings.Contains(acl(), "79.") {
		t.Error("addresses remain after removing the names")
	}
	if strings.Contains(allow(), "79.") {
		t.Errorf("addresses remain in the allowlist: %s", allow())
	}
}
