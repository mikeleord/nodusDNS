package filter

// Limits and blocks of dnsdist tested with the real dnsdist: the queries
// arrive over plain-text DoH (as from the panel) with X-Forwarded-For, so
// they seem to come from an Internet address.

import (
	"bytes"
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
	"golang.org/x/net/http2"

	"nodusdns/internal/store"
)

// dnsdistLab: a dnsdist with the real rules and the files of a Manager.
type dnsdistLab struct {
	t   *testing.T
	m   *Manager
	dir string
	udp string // address of the plain DNS
	doh string // address of the plain-text DoH
	log string // file with what dnsdist writes
	hc  *http.Client
}

func freePort(t *testing.T) string {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().String()
}

// newDnsdistLab prepares the files with prepare (before the start) and starts dnsdist.
func newDnsdistLab(t *testing.T, prepare func(m *Manager, dir string)) *dnsdistLab {
	return newDnsdistLabConf(t, prepare, nil)
}

// newDnsdistLabConf: like newDnsdistLab; extra(dir) gives extra lines for
// dnsdist.conf, before the nodusDNS Lua file.
func newDnsdistLabConf(t *testing.T, prepare func(m *Manager, dir string), extra func(dir string) string) *dnsdistLab {
	bin, err := exec.LookPath("dnsdist")
	if err != nil {
		t.Skip("dnsdist not installed")
	}
	up := fakeUpstream(t, map[string]string{"public.example": "9.9.9.9", "slow.example": "slow", "alias.example": "list.example>9.9.9.9", "rebind.example": "192.168.1.1"})
	dir := t.TempDir()
	st, err := store.Open(filepath.Join(dir, "t.db"), nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	m, err := New(st, dir, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	m.RunDir = filepath.Join(dir, "run")
	m.DnsdistRun = filepath.Join(dir, "dnsdist-run")
	for _, d := range []string{m.RunDir, m.DnsdistRun} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := m.Rebuild(false); err != nil {
		t.Fatal(err)
	}
	prepare(m, dir)

	udp := freePort(t)
	doh := freePort(t)
	lua, _ := filepath.Abs("../../deploy/dnsdist-nodusdns.lua")
	conf := filepath.Join(dir, "dnsdist.conf")
	more := ""
	if extra != nil {
		more = extra(dir)
	}
	os.WriteFile(conf, []byte(fmt.Sprintf("setLocal(%q)\nsetACL({\"127.0.0.0/8\"})\nnewServer({address=\"127.0.0.1:%d\"}):setUp()\n"+
		"ndDataDir = %q\nndRunDir = %q\nndAppRunDir = %q\nndLoggerAddr = \"127.0.0.1:9\"\nndDoHBackend = %q\n%sdofile(%q)\n",
		udp, up, dir+"/", m.DnsdistRun+"/", m.RunDir+"/", doh, more, lua)), 0o600)
	logPath := filepath.Join(dir, "dnsdist.log")
	logf, _ := os.Create(logPath)
	t.Cleanup(func() { logf.Close() })
	cmd := exec.Command(bin, "--supervised", "--disable-syslog", "-C", conf)
	cmd.Stdout, cmd.Stderr = logf, logf
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cmd.Process.Kill(); cmd.Wait() })
	lab := &dnsdistLab{t: t, m: m, dir: dir, udp: udp, doh: doh, log: logPath, hc: &http.Client{Timeout: 3 * time.Second,
		Transport: &http2.Transport{AllowHTTP: true, DialTLSContext: func(ctx context.Context, n, a string, _ *tls.Config) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, n, a)
		}}}}
	// ready when it answers from home
	for end := time.Now().Add(15 * time.Second); ; time.Sleep(200 * time.Millisecond) {
		if code, _ := lab.ask("127.0.0.1", "", "public.example"); code == 200 {
			break
		}
		if time.Now().After(end) {
			b, _ := os.ReadFile(logPath)
			t.Fatalf("dnsdist not ready:\n%s", b)
		}
	}
	t.Cleanup(func() { lab.checkLogPrivacy() })
	return lab
}

// ask: a DoH query from from (X-Forwarded-For), with the ID in the path if
// given. Returns the HTTP code and, if 200, the DNS code.
func (l *dnsdistLab) ask(from, id, name string) (int, dnsmessage.RCode) {
	q := dnsmessage.Message{Header: dnsmessage.Header{RecursionDesired: true},
		Questions: []dnsmessage.Question{{Name: dnsmessage.MustNewName(name + "."), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}}}
	b, _ := q.Pack()
	path := "/dns-query"
	if id != "" {
		path += "/" + id
	}
	req, _ := http.NewRequest("POST", "http://"+l.doh+path, bytes.NewReader(b))
	req.Header.Set("Content-Type", "application/dns-message")
	req.Header.Set("X-Forwarded-For", from)
	resp, err := l.hc.Do(req)
	if err != nil {
		return 0, 0
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != 200 {
		return resp.StatusCode, 0
	}
	var r dnsmessage.Message
	if r.Unpack(body) != nil {
		return -1, 0
	}
	return 200, r.RCode
}

// burst: n queries in a row; how many REFUSED answers and how many good ones.
func (l *dnsdistLab) burst(n int, from, id string) (refused, ok int) {
	for i := 0; i < n; i++ {
		code, rc := l.ask(from, id, "public.example")
		switch {
		case code == 200 && rc == dnsmessage.RCodeRefused:
			refused++
		case code == 200 && rc == dnsmessage.RCodeSuccess:
			ok++
		}
	}
	return refused, ok
}

// logHas waits up to 10 seconds for dnsdist to write a line with all the parts.
func (l *dnsdistLab) logHas(parts ...string) string {
	for end := time.Now().Add(10 * time.Second); time.Now().Before(end); time.Sleep(250 * time.Millisecond) {
		b, _ := os.ReadFile(l.log)
	line:
		for _, s := range strings.Split(string(b), "\n") {
			for _, p := range parts {
				if !strings.Contains(s, p) {
					continue line
				}
			}
			return s
		}
	}
	return ""
}

func (l *dnsdistLab) dump() string {
	b, _ := os.ReadFile(l.log)
	return string(b)
}

// devicesTxt: a "tel" device (id 1) without profile, recognised by its ID.
func devicesTxt(t *testing.T, dir string) {
	if err := os.WriteFile(filepath.Join(dir, "devices.txt"), []byte("d 1 tel - 0\n"), 0o600); err != nil {
		t.Fatal(err)
	}
}

// With "only the devices with an ID" the limit for whoever comes from outside without
// ID must apply as with DNS open to everyone (before it was always off).
func TestLimitDevicesOnly(t *testing.T) {
	for _, mode := range []string{CryptDevices, CryptAll} {
		t.Run(mode, func(t *testing.T) {
			lab := newDnsdistLab(t, func(m *Manager, dir string) {
				devicesTxt(t, dir)
				if err := m.SetCrypt(mode); err != nil {
					t.Fatal(err)
				}
				if err := m.SetPublicQPS(5); err != nil {
					t.Fatal(err)
				}
			})
			// from outside without ID: beyond the limit (5 per second, burst 20) it is refused
			if refused, _ := lab.burst(60, "203.0.113.7", ""); refused == 0 {
				t.Errorf("no refusal for an external address without ID\n%s", lab.dump())
			}
			// no limit from home
			if refused, ok := lab.burst(60, "127.0.0.1", ""); refused != 0 || ok != 60 {
				t.Errorf("from home: %d refused, %d good", refused, ok)
			}
		})
	}
}

// Limit per device with ID: from outside beyond the limit it is refused, from home
// never; 0 = off. The per-address limit does not touch whoever has an ID.
func TestLimitPerID(t *testing.T) {
	for _, qps := range []int{5, 0} {
		t.Run(fmt.Sprint(qps), func(t *testing.T) {
			lab := newDnsdistLab(t, func(m *Manager, dir string) {
				devicesTxt(t, dir)
				if err := m.SetCrypt(CryptDevices); err != nil {
					t.Fatal(err)
				}
				if err := m.SetPublicQPS(5); err != nil {
					t.Fatal(err)
				}
				if err := m.SetIDQPS(qps); err != nil {
					t.Fatal(err)
				}
			})
			refused, ok := lab.burst(60, "203.0.113.8", "tel")
			if qps > 0 && (refused == 0 || ok == 0) {
				t.Errorf("limit %d from outside: %d refused, %d good\n%s", qps, refused, ok, lab.dump())
			}
			if qps == 0 && (refused != 0 || ok != 60) {
				t.Errorf("limit off from outside: %d refused, %d good", refused, ok)
			}
			if qps > 0 && lab.logHas("nodusdns: id limit exceeded ip=203.0.113.8 limit=") == "" {
				t.Errorf("missing log line\n%s", lab.dump())
			}
			if refused, ok := lab.burst(60, "127.0.0.1", "tel"); refused != 0 || ok != 60 {
				t.Errorf("from home with ID: %d refused, %d good", refused, ok)
			}
		})
	}
}

// Automatic blocking for whoever uses an ID: own thresholds, the address is rejected
// (not the ID), it shows among the blocked, it is unblocked from the panel.
func TestAbuseID(t *testing.T) {
	lab := newDnsdistLab(t, func(m *Manager, dir string) {
		devicesTxt(t, dir)
		must := func(err error) {
			if err != nil {
				t.Fatal(err)
			}
		}
		must(m.SetCrypt(CryptDevices))
		must(m.SetIDQPS(0))
		must(m.SetAbuse(Abuse{QPS: 1000, Minutes: 5, IDs: true, IDQPS: 1}, ""))
		must(m.SetAbuseOn(true))
	})
	// 1 per second on average over 10 seconds: 40 queries in a row are enough
	lab.burst(40, "203.0.113.9", "tel")
	var blocked bool
	for end := time.Now().Add(25 * time.Second); time.Now().Before(end) && !blocked; time.Sleep(500 * time.Millisecond) {
		_, rc := lab.ask("203.0.113.9", "tel", "public.example")
		blocked = rc == dnsmessage.RCodeRefused
		if !blocked {
			lab.burst(10, "203.0.113.9", "tel")
		}
	}
	if !blocked {
		t.Fatalf("address with ID over the threshold not refused\n%s", lab.dump())
	}
	// the same ID from another address works
	if code, rc := lab.ask("203.0.113.10", "tel", "public.example"); code != 200 || rc != dnsmessage.RCodeSuccess {
		t.Errorf("same ID from another address: %d %v", code, rc)
	}
	if lab.logHas("nodusdns: dns blocked ip=203.0.113.9 network=203.0.113.9/32 reason=id-queries duration=300 action=rejected") == "" {
		t.Errorf("missing log line\n%s", lab.dump())
	}
	var list []BlockedNet
	for end := time.Now().Add(5 * time.Second); time.Now().Before(end); time.Sleep(250 * time.Millisecond) {
		if list, _ = lab.m.Blocked(); len(list) > 0 {
			break
		}
	}
	if len(list) != 1 || list[0].Net != "203.0.113.9/32" || list[0].Reason != ReasonIDQPS || !list[0].Full {
		t.Fatalf("list of blocked: %+v", list)
	}
	if err := lab.m.Unblock("203.0.113.9/32"); err != nil {
		t.Fatal(err)
	}
	var free bool
	for end := time.Now().Add(5 * time.Second); time.Now().Before(end) && !free; time.Sleep(250 * time.Millisecond) {
		_, rc := lab.ask("203.0.113.9", "tel", "public.example")
		free = rc == dnsmessage.RCodeSuccess
	}
	if !free {
		t.Error("unblock failed")
	}
}

// With the option off whoever uses an ID is never rejected by automatic blocking.
func TestAbuseIDOff(t *testing.T) {
	lab := newDnsdistLab(t, func(m *Manager, dir string) {
		devicesTxt(t, dir)
		for _, err := range []error{m.SetCrypt(CryptDevices), m.SetIDQPS(0),
			m.SetAbuse(Abuse{QPS: 1000, Minutes: 5, IDs: false, IDQPS: 1}, ""), m.SetAbuseOn(true)} {
			if err != nil {
				t.Fatal(err)
			}
		}
	})
	if b, _ := os.ReadFile(filepath.Join(lab.dir, "abuse.txt")); !strings.Contains(string(b), "\nid_queries=0\n") {
		t.Errorf("abuse.txt with the option off:\n%s", b)
	}
	for end := time.Now().Add(13 * time.Second); time.Now().Before(end); time.Sleep(500 * time.Millisecond) {
		if refused, _ := lab.burst(10, "203.0.113.11", "tel"); refused > 0 {
			t.Fatalf("refused with the option off\n%s", lab.dump())
		}
	}
	if s := lab.logHas("nodusdns: dns blocked"); s != "" {
		t.Errorf("block line with the option off: %s", s)
	}
}

// Every new dynamic block leaves a log line with IP, reason, duration and
// action; a block already written is not repeated.
func TestAbuseLog(t *testing.T) {
	lab := newDnsdistLab(t, func(m *Manager, dir string) {
		for _, err := range []error{m.SetCrypt(CryptAll), m.SetPublicQPS(PublicQPSMax),
			m.SetAbuse(Abuse{QPS: 1, Minutes: 3}, ""), m.SetAbuseOn(true)} {
			if err != nil {
				t.Fatal(err)
			}
		}
	})
	var line string
	for end := time.Now().Add(20 * time.Second); time.Now().Before(end) && line == ""; {
		lab.burst(30, "203.0.113.20", "")
		line = lab.logHas("nodusdns: dns blocked ip=203.0.113.20 network=203.0.113.20/32 reason=queries duration=", "action=rejected")
	}
	if line == "" {
		t.Fatalf("missing block line\n%s", lab.dump())
	}
	if !regexp.MustCompile(`duration=1[0-9]{2} action=rejected`).MatchString(line) {
		t.Errorf("duration or action: %s", line)
	}
	lab.burst(30, "203.0.113.20", "")
	time.Sleep(3 * time.Second)
	if n := strings.Count(lab.dump(), "nodusdns: dns blocked ip=203.0.113.20 network=203.0.113.20/32 reason=queries duration="); n < 1 || n > 2 {
		t.Errorf("%d lines for the same block (at most slowed + refused)\n%s", n, lab.dump())
	}
	if n := strings.Count(lab.dump(), "action=rejected"); n != 1 {
		t.Errorf("%d refused lines for a single block", n)
	}
}

// Second level: the 2nd rejection in 24 hours of the same address. Without
// CrowdSec nodusDNS blocks it for long; with CrowdSec on it stays short and the
// line says repeat=1 crowdsec=1. It lasts more than a minute (minimum block).
func TestAbuseRepeat(t *testing.T) {
	if testing.Short() {
		t.Skip("long test")
	}
	for _, cs := range []bool{false, true} {
		t.Run(fmt.Sprint("crowdsec=", cs), func(t *testing.T) {
			t.Parallel()
			lab := newDnsdistLab(t, func(m *Manager, dir string) {
				m.CrowdSecOn = func() bool { return cs }
				for _, err := range []error{m.SetCrypt(CryptAll), m.SetPublicQPS(PublicQPSMax),
					m.SetAbuse(Abuse{QPS: 1, Minutes: 1, Repeat: 2, LongHours: 2}, ""), m.SetAbuseOn(true)} {
					if err != nil {
						t.Fatal(err)
					}
				}
			})
			const ip = "203.0.113.40"
			strike := func(n int) string {
				for end := time.Now().Add(20 * time.Second); time.Now().Before(end); {
					lab.burst(30, ip, "")
					if l := lab.logHas("ip="+ip+" ", "action=rejected", fmt.Sprintf("count=%d ", n)); l != "" {
						return l
					}
				}
				t.Fatalf("missing block no. %d\n%s", n, lab.dump())
				return ""
			}
			if l := strike(1); !strings.Contains(l, "repeat=0 crowdsec="+map[bool]string{false: "0", true: "1"}[cs]) {
				t.Errorf("first block: %s", l)
			}
			// wait for the end of the first block (60 seconds)
			for end := time.Now().Add(90 * time.Second); ; time.Sleep(2 * time.Second) {
				if _, rc := lab.ask(ip, "", "public.example"); rc == dnsmessage.RCodeSuccess {
					break
				}
				if time.Now().After(end) {
					t.Fatal("the first block does not end")
				}
			}
			l := strike(2)
			if !cs && !strings.Contains(l, "duration=7200 action=rejected count=2 repeat=1 crowdsec=0") {
				t.Errorf("without CrowdSec: %s", l)
			}
			if cs && !regexp.MustCompile(`duration=[0-9]{1,2} action=rejected count=2 repeat=1 crowdsec=1`).MatchString(l) {
				t.Errorf("with CrowdSec: %s", l)
			}
			var list []BlockedNet
			for end := time.Now().Add(5 * time.Second); time.Now().Before(end); time.Sleep(250 * time.Millisecond) {
				if list, _ = lab.m.Blocked(); len(list) == 1 && (cs || list[0].Reason == ReasonRepeat) {
					break
				}
			}
			if len(list) != 1 || !list[0].Full {
				t.Fatalf("blocked: %+v", list)
			}
			left := time.Until(list[0].Until)
			if !cs && (list[0].Reason != ReasonRepeat || left < time.Hour) {
				t.Errorf("without CrowdSec want a long block: %+v (%v)", list[0], left)
			}
			if cs && left > 2*time.Minute {
				t.Errorf("with CrowdSec the block must stay short: %+v", list[0])
			}
		})
	}
}

// The CrowdSec bans apply also to whoever uses an ID if the option is on;
// off, whoever uses an ID passes. The own networks always pass.
func TestCrowdSecIDs(t *testing.T) {
	for _, ids := range []bool{true, false} {
		t.Run(fmt.Sprint("per_id=", ids), func(t *testing.T) {
			lab := newDnsdistLab(t, func(m *Manager, dir string) {
				devicesTxt(t, dir)
				for _, err := range []error{m.SetCrypt(CryptAll), m.SetAbuse(Abuse{QPS: 1000, Minutes: 5, IDs: ids, IDQPS: 1000}, "")} {
					if err != nil {
						t.Fatal(err)
					}
				}
				os.WriteFile(filepath.Join(m.RunDir, "crowdsec-1.txt"), []byte("203.0.113.50/32\n127.0.0.1/32\n"), 0o644)
				os.WriteFile(filepath.Join(m.RunDir, "crowdsec.idx"), []byte("crowdsec-1.txt\n"), 0o644)
			})
			// the rule reaches the dnsdist threads with a little delay:
			// wait until whoever is banned and does not use an ID is dropped
			for end := time.Now().Add(5 * time.Second); ; time.Sleep(100 * time.Millisecond) {
				if code, _ := lab.ask("203.0.113.50", "", "public.example"); code != 200 {
					break
				}
				if time.Now().After(end) {
					t.Fatalf("CrowdSec ban not applied\n%s", lab.dump())
				}
			}
			code, rc := lab.ask("203.0.113.50", "tel", "public.example")
			if ok := code == 200 && rc == dnsmessage.RCodeSuccess; ok == ids {
				t.Errorf("ID from a banned address: %d %v", code, rc)
			}
			if code, rc := lab.ask("203.0.113.51", "tel", "public.example"); code != 200 || rc != dnsmessage.RCodeSuccess {
				t.Errorf("ID from a free address: %d %v", code, rc)
			}
			if code, rc := lab.ask("127.0.0.1", "", "public.example"); code != 200 || rc != dnsmessage.RCodeSuccess {
				t.Errorf("own network in the list: %d %v", code, rc)
			}
		})
	}
}

// checkLogPrivacy: the "nodusdns:" lines of dnsdist have only address,
// reason, duration and counters; never domains, devices or IDs.
func (l *dnsdistLab) checkLogPrivacy(secrets ...string) {
	l.t.Helper()
	ok := regexp.MustCompile(`^nodusdns: (dns blocked ip=[0-9a-f.:]+ network=[0-9a-f.:]+/\d+ reason=[a-z-]+ duration=\d+ action=(slowed|rejected) count=\d+ repeat=[01] crowdsec=[01]|id limit exceeded ip=[0-9a-f.:]+ limit=\d+)$`)
	for _, m := range regexp.MustCompile(`msg="(nodusdns: [^"]*)"`).FindAllStringSubmatch(l.dump(), -1) {
		if !ok.MatchString(m[1]) {
			l.t.Errorf("log line out of format: %q", m[1])
		}
		for _, s := range append(secrets, "example", "device", "tel") {
			if strings.Contains(m[1], s) {
				l.t.Errorf("log line with %q: %q", s, m[1])
			}
		}
	}
}
