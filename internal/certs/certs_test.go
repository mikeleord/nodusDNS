package certs

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"nodusdns/internal/store"
)

func selfSigned(t *testing.T, names []string, notBefore, notAfter time.Time) (chain, key []byte) {
	t.Helper()
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: names[0]},
		DNSNames: names, NotBefore: notBefore, NotAfter: notAfter}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	kd, _ := x509.MarshalECPrivateKey(k)
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kd})
}

func newManager(t *testing.T) *Manager {
	t.Helper()
	dir := t.TempDir()
	db, err := store.Open(filepath.Join(dir, "t.db"), nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	m, err := New(db, dir, filepath.Join(dir, "live", "fullchain.pem"), "")
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func TestCheckConf(t *testing.T) {
	ok := Conf{Domain: "dns.example.com", Wildcard: true, Provider: "cloudflare"}
	if err := CheckConf(ok, map[string]string{"token": "x"}); err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]struct {
		c   Conf
		sec map[string]string
	}{
		"without token":    {ok, map[string]string{}},
		"name without dot": {Conf{Domain: "dns", Provider: "manual"}, nil},
		"uppercase name":   {Conf{Domain: "DNS.example.com", Provider: "manual"}, nil},
		"wildcard on http": {Conf{Domain: "dns.example.com", Wildcard: true, Provider: "http"}, nil},
		"unknown provider": {Conf{Domain: "dns.example.com", Provider: "nosuch"}, nil},
		"email":            {Conf{Domain: "dns.example.com", Provider: "manual", Email: "none"}, nil},
		"incomplete ovh":   {Conf{Domain: "dns.example.com", Provider: "ovh"}, map[string]string{"app_key": "a"}},
	} {
		if CheckConf(c.c, c.sec) == nil {
			t.Errorf("%s: should have been refused", name)
		}
	}
	// manual and HTTP ask for no secrets; the HTTP port is optional
	if err := CheckConf(Conf{Domain: "dns.example.com", Provider: "http"}, nil); err != nil {
		t.Error(err)
	}
	if err := CheckConf(Conf{Domain: "dns.example.com", Provider: "manual", Wildcard: true}, nil); err != nil {
		t.Error(err)
	}
}

func TestNeedsRenew(t *testing.T) {
	now := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)
	nb := now.AddDate(0, 0, -10)
	cases := []struct {
		after time.Time
		want  bool
	}{
		{nb.AddDate(0, 0, 90), false}, // 90 days, 80 left
		{now.AddDate(0, 0, 31), false},
		{now.AddDate(0, 0, 29), true},
		{now.AddDate(0, 0, -1), true},
	}
	for _, c := range cases {
		if got := NeedsRenew(Cert{OK: true, NotBefore: c.after.AddDate(0, 0, -90), NotAfter: c.after}, now); got != c.want {
			t.Errorf("expiry %s: %v, want %v", c.after.Format("02/01"), got, c.want)
		}
	}
	// 45-day certificate: renewal at a third of the lifetime (15 days before)
	short := Cert{OK: true, NotBefore: now.AddDate(0, 0, -20), NotAfter: now.AddDate(0, 0, 25)}
	if NeedsRenew(short, now) {
		t.Error("45 days: 25 left, too early")
	}
	short.NotAfter = now.AddDate(0, 0, 14)
	short.NotBefore = short.NotAfter.AddDate(0, 0, -45)
	if !NeedsRenew(short, now) {
		t.Error("45 days: 14 left, must be renewed")
	}
	if NeedsRenew(Cert{}, now) {
		t.Error("no certificate: no renewal")
	}
}

func TestUploadInstall(t *testing.T) {
	m := newManager(t)
	now := time.Now()
	chain, key := selfSigned(t, []string{"dns.example.com", "*.dns.example.com"}, now.Add(-time.Hour), now.AddDate(0, 0, 90))
	_, other := selfSigned(t, []string{"dns.example.com"}, now.Add(-time.Hour), now.AddDate(0, 0, 90))
	if m.Upload(chain, other) == nil {
		t.Fatal("key of another certificate accepted")
	}
	old, oldKey := selfSigned(t, []string{"dns.example.com"}, now.AddDate(0, 0, -100), now.AddDate(0, 0, -10))
	if m.Upload(old, oldKey) == nil {
		t.Fatal("expired certificate accepted")
	}
	if err := m.Upload(chain, key); err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{"fullchain.pem", "privkey.pem", "reload"} {
		st, err := os.Stat(filepath.Join(m.Out, f))
		if err != nil {
			t.Fatal(err)
		}
		if st.Mode().Perm() != 0o600 {
			t.Errorf("%s: permissions %o, want 600", f, st.Mode().Perm())
		}
	}
	if st, _ := os.Stat(m.Out); st.Mode().Perm() != 0o700 {
		t.Errorf("tls folder: permissions %o", st.Mode().Perm())
	}
	if m.Store.Setting("cert_source", "") != "upload" {
		t.Error("origin not saved")
	}
	// not yet copied by systemd: the new one shows only after 2 minutes
	if c := m.Current(); c.OK {
		t.Error("the certificate in use is not there yet")
	}
	old2 := time.Now().Add(-5 * time.Minute)
	os.Chtimes(filepath.Join(m.Out, "reload"), old2, old2)
	c := m.Current()
	if !c.OK || !c.Pending || len(c.Names) != 2 || c.DaysLeft() < 88 {
		t.Errorf("waiting for installation: %+v", c)
	}
	// after the copy to /etc it is the one in use
	os.MkdirAll(filepath.Dir(m.Live), 0o755)
	os.WriteFile(m.Live, chain, 0o644)
	if c := m.Current(); !c.OK || c.Pending {
		t.Errorf("installed: %+v", c)
	}
}

func TestSecrets(t *testing.T) {
	m := newManager(t)
	if err := m.SaveSecrets("ovh", map[string]string{"endpoint": "ovh-eu", "app_key": "k", "app_secret": "s", "consumer_key": "c"}); err != nil {
		t.Fatal(err)
	}
	// a secret left empty does not delete the saved one
	if err := m.SaveSecrets("ovh", map[string]string{"endpoint": "ovh-ca", "app_key": "k2"}); err != nil {
		t.Fatal(err)
	}
	s := m.Secrets("ovh")
	if s["endpoint"] != "ovh-ca" || s["app_key"] != "k2" || s["app_secret"] != "s" || s["consumer_key"] != "c" {
		t.Errorf("secrets: %v", s)
	}
	st, _ := os.Stat(filepath.Join(m.Dir, "secrets.json"))
	if st.Mode().Perm() != 0o600 {
		t.Errorf("secrets.json: permissions %o", st.Mode().Perm())
	}
	if m.SaveSecrets("nosuch", nil) == nil {
		t.Error("unknown provider accepted")
	}
	// the configuration holds no secrets
	m.SaveConf(Conf{Domain: "dns.example.com", Provider: "ovh"})
	if c := m.Store.Setting("cert_conf", ""); c == "" || strings.Contains(c, "k2") || strings.Contains(c, "secret") {
		t.Errorf("cert_conf: %s", c)
	}
}

func TestAccountKeyReused(t *testing.T) {
	m := newManager(t)
	u1, _, err := m.account(true, "")
	if err != nil {
		t.Fatal(err)
	}
	u2, _, _ := m.account(true, "")
	u3, _, _ := m.account(false, "")
	if !u1.key.(*ecdsa.PrivateKey).Equal(u2.key) {
		t.Error("the account key must be reused")
	}
	if u1.key.(*ecdsa.PrivateKey).Equal(u3.key) {
		t.Error("staging and production must have separate accounts")
	}
}

func TestManualConfirm(t *testing.T) {
	t.Setenv("LEGO_DISABLE_CNAME_SUPPORT", "true") // no external DNS in the test
	m := newManager(t)
	p := &manualProvider{m: m}
	ctx := t.Context()
	p.Present(ctx, "dns.example.com", "tok", "tok.key1")
	p.Present(ctx, "dns.example.com", "tok2", "tok2.key2")
	s := m.Status()
	if !s.WaitUser || len(s.Manual) != 2 || s.Manual[0].Name != "_acme-challenge.dns.example.com" || s.Manual[0].Value == s.Manual[1].Value {
		t.Fatalf("manual records: %+v", s)
	}
	done := make(chan error)
	go func() { done <- m.waitUser(ctx) }()
	select {
	case <-done:
		t.Fatal("it should not have continued without confirmation")
	case <-time.After(100 * time.Millisecond):
	}
	m.Confirm()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if m.waitUser(ctx) != nil || m.Status().WaitUser {
		t.Error("after the confirmation there is no more waiting")
	}
}

// Two names (domain and wildcard): wait only once; cancelling, the
// request ends at once, instead of repeating every 2 seconds.
func TestManualReady(t *testing.T) {
	t.Setenv("LEGO_DISABLE_CNAME_SUPPORT", "true")
	count := func(m *Manager) int {
		return strings.Count(strings.Join(m.Status().Log, "\n"), "records confirmed")
	}
	m := newManager(t)
	p := &manualProvider{m: m}
	p.Present(t.Context(), "dns.example.com", "tok", "tok.key1")
	p.Present(t.Context(), "dns.example.com", "tok2", "tok2.key2")
	m.Confirm()
	for range 2 {
		if stop, err := p.ready(t.Context(), 10*time.Millisecond); !stop || err != nil {
			t.Fatal(stop, err)
		}
	}
	if count(m) != 1 {
		t.Errorf("wait repeated %d times", count(m))
	}

	m = newManager(t)
	p = &manualProvider{m: m}
	ctx, cancel := context.WithCancel(t.Context())
	p.Present(ctx, "dns.example.com", "tok", "tok.key1")
	m.Confirm()
	time.AfterFunc(50*time.Millisecond, cancel)
	start := time.Now()
	for range 2 {
		if stop, err := p.ready(ctx, time.Minute); !stop || !errors.Is(err, context.Canceled) {
			t.Fatalf("stop %v, error %v: lego would repeat the call", stop, err)
		}
	}
	if time.Since(start) > 5*time.Second {
		t.Error("cancelling does not interrupt the wait")
	}
}

func TestAutoRenew(t *testing.T) {
	for _, c := range []struct {
		c    Conf
		want bool
	}{{Conf{Provider: "ovh"}, true}, {Conf{Provider: "ovh", NoAuto: true}, false}, {Conf{Provider: "manual"}, false}, {Conf{Provider: "http"}, true}} {
		if c.c.AutoRenew() != c.want {
			t.Errorf("%+v: want %v", c.c, c.want)
		}
	}
	e := explain(errors.New("urn:ietf:params:acme:error:caa :: CAA record for dns.example.com prevents issuance"))
	if !strings.Contains(e.Error(), "validationmethods") {
		t.Error(e)
	}
}
