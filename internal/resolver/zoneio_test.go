package resolver

import (
	"bytes"
	"encoding/csv"
	"fmt"
	"strings"
	"testing"

	"nodusdns/internal/store"
)

const bindFile = `$ORIGIN home.example.
$TTL 3600
@   IN SOA ns1 admin ( 2026010101 3600
        900 604800 300 ) ; comment
    IN NS ns1
    IN MX 10 mail2
nas 600 IN A 192.168.1.20
        IN AAAA fd00::20
www IN CNAME nas
@   IN TXT "v=spf1 -all" " says \"hello\""
_sip._tcp IN SRV 1 2 5060 nas
@   IN CAA 0 issue "letsencrypt.org"
web IN HTTPS 1 . alpn="h2,h3"
x   IN NAPTR 1 1 "u" "x" "" .
www IN A 192.168.1.9
`

func one(t *testing.T, recs []store.ZoneRecord, host, typ string) store.ZoneRecord {
	t.Helper()
	for _, r := range recs {
		if r.Host == host && r.Type == typ {
			return r
		}
	}
	t.Fatalf("missing %s %s in %+v", host, typ, recs)
	return store.ZoneRecord{}
}

func TestImportBIND(t *testing.T) {
	im, err := ParseZoneFile(bindFile, "", "", nil)
	if err != nil || len(im.Zones) != 1 || im.Zones[0].Name != "home.example" || im.Zones[0].TTL != 3600 {
		t.Fatalf("%+v %v", im, err)
	}
	if len(im.Skipped) != 1 || !strings.Contains(im.Skipped[0], "NAPTR") {
		t.Fatalf("skipped: %q", im.Skipped)
	}
	recs, _, bad := CheckImport(im.Zones[0].Records, nil)
	if len(bad) != 1 || !strings.Contains(bad[0], "www") { // CNAME and A on the same name
		t.Fatalf("skipped: %q", bad)
	}
	if r := one(t, recs, "nas", "A"); r.Value != "192.168.1.20" || r.TTL != 600 {
		t.Fatalf("%+v", r)
	}
	if r := one(t, recs, "nas", "AAAA"); r.TTL != 0 {
		t.Fatalf("zone TTL not to be repeated: %+v", r)
	}
	if r := one(t, recs, "@", "TXT"); r.Value != `v=spf1 -all says "hello"` {
		t.Fatalf("%q", r.Value)
	}
	if r := one(t, recs, "@", "MX"); r.Prio != 10 || r.Value != "mail2.home.example" {
		t.Fatalf("%+v", r)
	}
	if r := one(t, recs, "_sip._tcp", "SRV"); r.Port != 5060 || r.Weight != 2 {
		t.Fatalf("%+v", r)
	}
	if r := one(t, recs, "@", "CAA"); r.Value != "issue letsencrypt.org" {
		t.Fatalf("%+v", r)
	}
	if r := one(t, recs, "web", "HTTPS"); r.Value != ". alpn=h2,h3" {
		t.Fatalf("%+v", r)
	}
	// what goes out comes back in identical, both BIND and CSV
	z := store.Zone{Name: "home.example", TTL: 3600, Serial: 1}
	var buf bytes.Buffer
	if err := ExportCSV(&buf, recs, nil); err != nil {
		t.Fatal(err)
	}
	for name, text := range map[string]string{"BIND": ExportBIND(z, recs, ""), "CSV": buf.String()} {
		im, err := ParseZoneFile(text, "", "", nil)
		if err != nil {
			t.Fatalf("%s: %v\n%s", name, err, text)
		}
		if n, dup, bad := CheckImport(im.Zones[0].Records, recs); len(n)+len(bad) > 0 || dup != len(recs) {
			t.Fatalf("%s: new %+v, already present %d of %d, skipped %q", name, n, dup, len(recs), bad)
		}
	}
}

func TestImportErrors(t *testing.T) {
	if _, err := ParseZoneFile("nas IN A 1.2.3.4\n", FmtBIND, "", nil); err == nil {
		t.Fatal("zone missing")
	}
	if _, err := ParseZoneFile("$INCLUDE /etc/passwd\n", FmtBIND, "home", nil); err == nil {
		t.Fatal("$INCLUDE must be refused")
	}
	if _, err := ParseZoneFile("$GENERATE 1-60000 h$ A 10.0.0.1\n", FmtBIND, "home", nil); err == nil {
		t.Fatal("too many records")
	}
	if _, err := ParseZoneFile("foo;bar\n1;2\n", FmtCSV, "home", nil); err == nil {
		t.Fatal("CSV without header")
	}
}

func TestImportHosts(t *testing.T) {
	const f = "127.0.0.1 localhost\n::1 localhost ip6-localhost\n192.168.1.5 nas nas.home # disk\n192.168.1.6 tv.other.example\njunk\n"
	im, err := ParseZoneFile(f, "", "home", []string{"home"})
	if err != nil || len(im.Zones) != 1 || len(im.Singles) != 1 || im.Singles[0].Name != "tv.other.example" || len(im.Skipped) != 1 {
		t.Fatalf("%+v %v", im, err)
	}
	recs, dup, _ := CheckImport(im.Zones[0].Records, nil)
	if len(recs) != 1 || dup != 1 || recs[0].Host != "nas" {
		t.Fatalf("%+v %d", recs, dup)
	}
	if im, _ = ParseZoneFile(f, "", "", nil); len(im.Singles) != 3 {
		t.Fatalf("without zones they are all single names: %+v", im)
	}
}

func TestImportCSV(t *testing.T) {
	const f = "Nome;Tipo;Valore;TTL;Fuori casa;Attivo\nnas;A;10.0.0.2;600;203.0.113.4;\nmail;MX;nas;;same;no\nx;A;10.0.0.3;abc;;\n"
	im, err := ParseZoneFile(f, "", "home", nil)
	if err != nil || len(im.Skipped) != 1 {
		t.Fatalf("%+v %v", im, err)
	}
	recs, _, bad := CheckImport(im.Zones[0].Records, nil)
	if len(bad) != 0 || len(recs) != 2 {
		t.Fatalf("%+v %q", recs, bad)
	}
	if r := one(t, recs, "nas", "A"); r.TTL != 600 || r.Ext != "203.0.113.4" {
		t.Fatalf("%+v", r)
	}
	if r := one(t, recs, "mail", "MX"); !r.Disabled || r.Ext != "same" || r.Value != "nas.home" {
		t.Fatalf("%+v", r)
	}
}

// Signed zones: the DNSSEC lines are skipped, however they are written, and the
// rest of the file goes in. Types may be written as TYPEnn.
func TestImportSigned(t *testing.T) {
	const f = `$ORIGIN home.example.
@ 3600 IN SOA ns a 1 2 3 4 300
@ 3600 IN NS ns
@ 3600 IN RRSIG 2 13 2 3600 20270101000000 20261201000000 1234 home.example. abcd==
@ 3600 IN RRSIG NS 13 2 3600 (
      20270101000000 20261201000000 1234 home.example. ; signature )
      abcd== )
@ IN DNSKEY 257 3 13 xx==
ds IN DS nosuch
  IN A 10.0.0.4
abc123 0 IN NSEC3 1 0 0 - xyz 1 46
x TYPE65534 \# 5 0D04D20001
rrsig IN A 10.0.0.5
nas TYPE1 \# 4 0A000006
t TXT "RRSIG ; ( not closed"
`
	im, err := ParseZoneFile(f, "", "", nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(im.Skipped) != 1 || !strings.HasPrefix(im.Skipped[0], "6 DNSSEC records") {
		t.Fatalf("skipped: %q", im.Skipped)
	}
	recs, _, bad := CheckImport(im.Zones[0].Records, nil)
	if len(recs) != 4 || len(bad) != 0 {
		t.Fatalf("%+v %q", recs, bad)
	}
	for host, ip := range map[string]string{"ds": "10.0.0.4", "rrsig": "10.0.0.5", "nas": "10.0.0.6"} {
		if r := one(t, recs, host, "A"); r.Value != ip {
			t.Fatalf("%+v", r)
		}
	}
	// a real error still points to the right line
	_, err = ParseZoneFile(strings.Replace(f, "10.0.0.5", "10.0.0.555", 1), "", "", nil)
	if err == nil || !strings.Contains(err.Error(), "line: 13:") {
		t.Fatal(err)
	}
}

// A text that a spreadsheet would run as a formula goes out harmless and comes
// back in as it was.
func TestCSVFormula(t *testing.T) {
	var recs []store.ZoneRecord
	for i, v := range []string{`=HYPERLINK("http://x.example")`, "+1", "-1", "@SUM(1)", "'=1", "''=1", "'quoted'", "'", "v=spf1 -all"} {
		recs = append(recs, store.ZoneRecord{Zone: "home.example", Host: fmt.Sprintf("t%d", i), Type: "TXT", Value: v})
	}
	var buf bytes.Buffer
	if err := ExportCSV(&buf, recs, nil); err != nil {
		t.Fatal(err)
	}
	rows, err := csv.NewReader(bytes.NewReader(buf.Bytes())).ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	for _, row := range rows[1:] {
		if strings.ContainsRune("=+-@", rune(row[3][0])) {
			t.Errorf("formula: %q", row[3])
		}
	}
	im, err := ParseZoneFile(buf.String(), FmtCSV, "", nil)
	if err != nil {
		t.Fatal(err)
	}
	for i, r := range im.Zones[0].Records {
		if r.Value != recs[i].Value {
			t.Errorf("%q came back as %q", recs[i].Value, r.Value)
		}
	}
}
