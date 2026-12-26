package main

import (
	"context"
	"os"
	"path/filepath"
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
