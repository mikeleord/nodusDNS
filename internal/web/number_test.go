package web

import (
	"net/url"
	"testing"
)

// Thousands: 1,234 in English, 1.234 in the other languages.
func TestGroupNum(t *testing.T) {
	for _, c := range []struct {
		lang string
		n    uint64
		want string
	}{{"en", 0, "0"}, {"en", 999, "999"}, {"en", 1234, "1,234"}, {"en", 50000000, "50,000,000"}, {"it", 1234567, "1.234.567"}, {"ro", 1234, "1.234"}} {
		if got := groupNum(c.lang, c.n); got != c.want {
			t.Errorf("%s %d: %q, want %q", c.lang, c.n, got, c.want)
		}
	}
}

// The limit of the lists can be typed with or without separators.
func TestListLimitSeparators(t *testing.T) {
	e := newEnv(t)
	for _, v := range []string{"10,000,000", "10.000.000", "10 000 000", "10000000"} {
		e.app.Store.SetSetting("list_limit", "")
		if ok, msg := e.post("/blocklist/limit", url.Values{"limit": {v}}); !ok || e.app.Store.Setting("list_limit", "") != "10000000" {
			t.Errorf("%q: %v %s, saved %q", v, ok, msg, e.app.Store.Setting("list_limit", ""))
		}
	}
	if ok, _ := e.post("/blocklist/limit", url.Values{"limit": {"9,999"}}); ok {
		t.Error("limit too low accepted")
	}
}
