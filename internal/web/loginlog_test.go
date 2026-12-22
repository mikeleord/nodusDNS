package web

import (
	"bytes"
	"log"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"regexp"
	"strings"
	"sync"
	"testing"

	"nodusdns/internal/realip"
)

// logBuf collects what the package writes with log.
type logBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *logBuf) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *logBuf) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

func captureLog(t *testing.T) *logBuf {
	l := &logBuf{}
	log.SetOutput(l)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })
	return l
}

// Every failed login leaves a line with the real IP and the reason.
// X-Forwarded-For counts only from a trusted proxy.
func TestLoginFailLog(t *testing.T) {
	e := newEnv(t)
	l := captureLog(t)
	var trusted []netip.Prefix
	h := realip.Handler(func() []netip.Prefix { return trusted }, e.h)
	post := func(from, xff string, v url.Values) {
		r := httptest.NewRequest("POST", "/login", strings.NewReader(v.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.Header.Set("Origin", "http://example.com")
		r.RemoteAddr = from
		if xff != "" {
			r.Header.Set("X-Forwarded-For", xff)
		}
		h.ServeHTTP(httptest.NewRecorder(), r)
	}
	post("198.51.100.4:5000", "", url.Values{"username": {"admin"}, "password": {"no"}})
	post("198.51.100.5:5000", "", url.Values{"username": {"nobody x\nfake ip=1.1.1.1"}, "password": {"no"}})
	// from whoever is not a trusted proxy the header does not count
	post("198.51.100.6:5000", "203.0.113.66", url.Values{"username": {"admin"}, "password": {"no"}})
	trusted = []netip.Prefix{netip.MustParsePrefix("198.51.100.7/32")}
	post("198.51.100.7:5000", "203.0.113.77", url.Values{"username": {"admin"}, "password": {"no"}})
	post("[::ffff:198.51.100.8]:5000", "", url.Values{"username": {"admin"}, "password": {"no"}})

	got := l.String()
	for _, want := range []string{
		"nodusdns: login failed ip=198.51.100.4 reason=password\n",
		"nodusdns: login failed ip=198.51.100.5 reason=unknown-user\n",
		"nodusdns: login failed ip=198.51.100.6 reason=password\n",
		"nodusdns: login failed ip=203.0.113.77 reason=password\n",
		"nodusdns: login failed ip=198.51.100.8 reason=password\n",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q in:\n%s", want, got)
		}
	}
	if strings.Contains(got, "203.0.113.66") {
		t.Errorf("X-Forwarded-For trusted from any client:\n%s", got)
	}

	// wrong API token
	r := httptest.NewRequest("GET", "/api/v1/stats", nil)
	r.RemoteAddr = "198.51.100.9:5000"
	r.Header.Set("Authorization", "Bearer wrong")
	h.ServeHTTP(httptest.NewRecorder(), r)
	if !strings.Contains(l.String(), "nodusdns: login failed ip=198.51.100.9 reason=api-token\n") {
		t.Errorf("wrong token without line:\n%s", l.String())
	}
	checkLogPrivacy(t, l.String(), "admin", "nobody", "wrong", "user=")
}

// Wrong two-step verification code.
func TestTwoFactorFailLog(t *testing.T) {
	e := newEnv(t)
	e.enable()
	l := captureLog(t)
	half := cookieNamed(e.password(), twoFACookie)
	if half == nil {
		t.Fatal("no second step")
	}
	if rec := e.codeStep(half, "000000x"); rec.Code != http.StatusOK && rec.Code != http.StatusSeeOther {
		t.Fatalf("code: %d", rec.Code)
	}
	// httptest.NewRequest uses 192.0.2.1
	if !strings.Contains(l.String(), "nodusdns: login failed ip=192.0.2.1 reason=2fa-code\n") {
		t.Errorf("missing line:\n%s", l.String())
	}
	checkLogPrivacy(t, l.String(), "admin", "000000x")
}

// checkLogPrivacy: the "nodusdns:" lines have only address, reason, duration
// and counters; never user names, passwords, domains or devices.
func checkLogPrivacy(t *testing.T, log string, secrets ...string) {
	t.Helper()
	ok := regexp.MustCompile(`^nodusdns: (login failed ip=[0-9a-f.:-]+ reason=[a-z0-9-]+|login blocked ip=[0-9a-f.:-]+ duration=\d+ count=\d+ repeat=[01] crowdsec=[01]|crowdsec unblocked ip=[0-9a-f.:/]+ from the panel|login unblocked ip=[0-9a-f.:]+ from the panel|login unblocked user from the panel)$`)
	for _, line := range strings.Split(log, "\n") {
		i := strings.Index(line, "nodusdns: ")
		if i < 0 {
			continue
		}
		line = line[i:]
		if !ok.MatchString(line) {
			t.Errorf("log line out of format: %q", line)
		}
		for _, s := range secrets {
			if strings.Contains(line, s) {
				t.Errorf("log line with %q: %q", s, line)
			}
		}
	}
}
