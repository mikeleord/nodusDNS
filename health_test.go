package main

import (
	"context"
	"nodusdns/internal/i18n"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"nodusdns/internal/health"
	"nodusdns/internal/modules/queryhistory"
)

// Self-repair: after 3 failed checks in a row it asks for the restart of the
// Recursor (restart file), then not before 10 minutes; a successful check
// resets the count.
func TestHealRecursor(t *testing.T) {
	flag := filepath.Join(t.TempDir(), "restart")
	ok := false
	now := time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)
	probe := healRecursor(func(context.Context) (bool, bool, string) { return ok, false, "SERVFAIL" },
		flag, func() time.Time { return now })
	step := func() string {
		_, _, d := probe(context.Background())
		now = now.Add(time.Minute)
		return d
	}
	reload := filepath.Join(filepath.Dir(flag), "reload")
	requested := func() bool {
		_, err := os.Stat(flag)
		_, err2 := os.Stat(reload)
		if (err == nil) != (err2 == nil) {
			t.Fatal("restart and reload must be written together: systemd only checks reload")
		}
		os.Remove(flag)
		os.Remove(reload)
		return err == nil
	}
	step()
	step()
	if requested() {
		t.Fatal("restart after 2 checks")
	}
	if d := step(); !requested() || d != "SERVFAIL · Recursor restart requested" {
		t.Fatalf("no restart after 3 checks: %q", d)
	}
	for i := 0; i < 8; i++ { // still failing: wait 10 minutes from the last one
		step()
		if requested() {
			t.Fatalf("restart repeated after %d minutes", i+1)
		}
	}
	step()
	step()
	if !requested() {
		t.Fatal("no second restart after 10 minutes")
	}
	ok = true
	step()
	ok = false
	step()
	step()
	if requested() {
		t.Fatal("the count was not reset after a successful check")
	}
}

// The query log is a problem only when it is on and does not record.
func TestQueryLogHealth(t *testing.T) {
	var st queryhistory.Status
	hm := health.New(nil, nil)
	queryLogHealth(hm, func() queryhistory.Status { return st })
	full := queryhistory.Config{MaxMB: 500}
	for _, c := range []struct {
		st     queryhistory.Status
		ok     bool
		detail string
	}{
		{queryhistory.Status{}, true, ""},
		{queryhistory.Status{On: true}, true, ""},
		{queryhistory.Status{LowDisk: true, Full: true}, true, ""},
		{queryhistory.Status{On: true, LowDisk: true, Free: 430 << 20}, false, "not recording: only 430 MB free on the disk, it starts again above 700 MB"},
		{queryhistory.Status{On: true, Full: true, Config: full}, false, "not recording: the log has reached its maximum space (500 MB)"},
	} {
		st = c.st
		ok, warn, detail := hm.Probes[0].Run(context.Background())
		if ok != c.ok || warn == ok || detail != c.detail {
			t.Errorf("%+v: %v %v %q", c.st, ok, warn, detail)
		}
	}
}

// openSUSE: a newer dnsdist or Recursor is something to check, not a failure.
func TestUpdatesHealth(t *testing.T) {
	file := filepath.Join(t.TempDir(), "updates")
	hm := &health.Manager{}
	updatesHealth(hm, file)
	for _, c := range []struct {
		text, detail string
		ok           bool
	}{
		{"-", "", true}, // no file: not openSUSE
		{"", "dnsdist and Recursor are the newest", true},
		{"dnsdist 2.1.4 2.1.5\n", "new version of dnsdist 2.1.5 (installed: 2.1.4): run install.sh again on the server", false},
		{"broken line of text\n", "dnsdist and Recursor are the newest", true},
	} {
		if c.text != "-" {
			if err := os.WriteFile(file, []byte(c.text), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		ok, warn, detail := hm.Probes[0].Run(context.Background())
		if ok != c.ok || warn != !c.ok || detail != c.detail {
			t.Errorf("%q: ok=%v warn=%v detail=%q", c.text, ok, warn, detail)
		}
	}
}

// Names and problems of the checks also go into the alerts, in the chosen
// language: each one must have its translation.
func TestHealthTranslated(t *testing.T) {
	src, err := os.ReadFile("health.go")
	if err != nil {
		t.Fatal(err)
	}
	same := map[string]bool{"Recursor": true, "CrowdSec": true, "Blocklist": true} // names
	var texts []string
	for _, m := range regexp.MustCompile(`hm\.Add\("[^"]+", "([^"]+)"`).FindAllStringSubmatch(string(src), -1) {
		if !same[m[1]] {
			texts = append(texts, m[1])
		}
	}
	if len(texts) < 10 {
		t.Fatalf("only %d names found", len(texts))
	}
	// shown only on the dashboard
	texts = append(texts, "starting: no answer (no answer from the server)", "answers in 12 ms", "none enabled", "all answer (3)", "waiting for dnsdist", "arriving",
		"listening: DoQ (853/udp)", "off", "off (certificate missing)", "the first one arrives shortly", "the last one 5 hours ago", "none",
		"15000 addresses in the list", "dnsdist and Recursor are the newest", "300 GB free")
	texts = append(texts, "no answer (timeout)", "answers SERVFAIL for example.com", "answers SERVFAIL for example.com (bogus)", "no address for example.com",
		"no answer (timeout) · Recursor restart requested", "no answer: DoH, Quad9", "no address: home.example",
		"dnsdist is not sending statistics to the app (check the logger in dnsdist.conf)",
		"last updated 4 days ago", "120000 domains, updated 3 hours ago", "update in progress", "none (encrypted DNS off)", "expired on 01/12/2026",
		"expires in 9 days, last request failed: 403", "expires in 9 days and must be renewed by hand: Settings › Certificates › Renew now",
		"expires in 9 days", "new certificate not yet installed in dnsdist (nodusdns-tls.path missing)", "valid for 60 more days",
		"dnsdist does not answer on 127.0.0.1:8053 (timeout)", "DoQ (853/udp), DoH3 (443/udp) not listening: dnsdist without QUIC or needs a restart",
		"90 MB free", "no backup on the server", "the last one is from 3 days ago",
		"not recording: only 400 MB free on the disk, it starts again above 700 MB", "not recording: the log has reached its maximum space (500 MB)",
		"new version of dnsdist 2.1.0 (installed: 2.0.0): run install.sh again on the server",
		"new version of dnsdist 2.1.0 (installed: 2.0.0), pdns-recursor 5.4.1 (installed: 5.4.0): run install.sh again on the server")
	if got := i18n.T("ro", "the last one 5 hours ago"); got != "ultima acum 5 ore" {
		t.Errorf("ro: %q", got)
	}
	english := regexp.MustCompile(`\b(the|for|ago|free|installed|expires|answers?|updated|days|hours|run|not|starting|last|listening)\b`)
	for _, lang := range []string{"it", "ro"} {
		for _, s := range texts {
			got := i18n.T(lang, s)
			if got == s || english.MatchString(got) || strings.Contains(got, "%!") {
				t.Errorf("%s: %q gives %q", lang, s, got)
			}
		}
	}
}
