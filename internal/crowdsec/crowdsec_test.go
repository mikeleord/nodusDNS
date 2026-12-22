package crowdsec

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"nodusdns/internal/store"
)

func TestRefresh(t *testing.T) {
	var full, delta string
	down := false
	var asked []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Api-Key") != "key" {
			w.WriteHeader(403)
			return
		}
		asked = append(asked, r.URL.Query().Get("startup"))
		switch {
		case down:
			w.WriteHeader(500)
		case r.URL.Query().Get("startup") == "true":
			w.Write([]byte(full))
		default:
			w.Write([]byte(delta))
		}
	}))
	defer srv.Close()
	st, err := store.Open(filepath.Join(t.TempDir(), "t.db"), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	m := New(st, t.TempDir())
	list := func() string {
		n, err := os.ReadFile(filepath.Join(m.RunDir, indexFile))
		if err != nil {
			return "nobody"
		}
		b, _ := os.ReadFile(filepath.Join(m.RunDir, strings.TrimSpace(string(n))))
		return strings.Join(strings.Fields(string(b)), " ")
	}

	m.Refresh(t.Context(), false)
	if list() != "nobody" || len(asked) != 0 {
		t.Fatal("when off it does nothing")
	}
	full = `{"deleted":[{"id":1,"value":"9.9.9.9"}],"new":[
	 {"id":1,"scope":"Ip","type":"ban","value":"203.0.113.1","duration":"3h59m57.6s"},
	 {"id":2,"scope":"ip","type":"ban","value":"203.0.113.2/32","duration":"22h"},
	 {"id":3,"scope":"Range","type":"ban","value":"198.51.100.7/24","duration":"1h"},
	 {"id":4,"scope":"Ip","type":"captcha","value":"203.0.113.4","duration":"1h"},
	 {"id":5,"scope":"Country","type":"ban","value":"IT","duration":"1h"},
	 {"id":6,"scope":"Range","type":"ban","value":"0.0.0.0/0","duration":"1h"},
	 {"id":7,"scope":"Ip","type":"ban","value":"203.0.113.7","duration":"-1h"},
	 {"id":8,"scope":"Ip","type":"ban","value":"203.0.113.2","duration":"1h"}]}`
	if err := m.SetOn(t.Context(), true); err != nil || m.Status().Key {
		t.Fatal(err)
	}
	if err := m.Save(t.Context(), srv.URL, "wrong"); err != ErrRefused || m.Status().Key {
		t.Fatalf("wrong key: %v", err)
	}
	for _, u := range []string{"", "ftp://x", "127.0.0.1:8080", "http://a:b@x"} {
		if m.Save(t.Context(), u, "key") == nil {
			t.Errorf("accepted %q", u)
		}
	}
	if err := m.Save(t.Context(), srv.URL+"/", "key"); err != nil {
		t.Fatal(err)
	}
	if got := list(); got != "198.51.100.0/24 203.0.113.1/32 203.0.113.2/32" || m.Status().Count != 3 {
		t.Fatalf("list: %q %+v", got, m.Status())
	}
	if err := m.Save(t.Context(), "http://other.example", ""); err != ErrNewKey {
		t.Errorf("key sent to another address: %v", err)
	}
	// one of the two decisions on .2 expires: the other still applies
	delta = `{"deleted":[{"id":2},{"id":1}],"new":[{"id":9,"scope":"Ip","type":"ban","value":"2001:db8::1","duration":"1h"}]}`
	m.Refresh(t.Context(), false)
	if got := list(); got != "198.51.100.0/24 2001:db8::1/128 203.0.113.2/32" || asked[len(asked)-1] != "false" {
		t.Errorf("changes: %q %v", got, asked)
	}
	delta = `{"deleted":null,"new":null}`
	if err := m.Refresh(t.Context(), false); err != nil {
		t.Errorf("without changes: %v", err)
	}
	before := list()
	down = true
	if err := m.Refresh(t.Context(), false); err == nil || list() != before || m.Status().Err == "" {
		t.Errorf("failure: %v %q", err, list())
	}
	down = false
	m.Refresh(t.Context(), false)
	if asked[len(asked)-1] != "true" || m.Status().Err != "" {
		t.Error("after a failure the full list is needed")
	}
	if fs, _ := filepath.Glob(filepath.Join(m.RunDir, listPrefix+"*")); len(fs) > 2 {
		t.Errorf("old files: %v", fs)
	}
	if err := m.SetOn(t.Context(), false); err != nil || list() != "" || m.Status().Count != 0 {
		t.Errorf("off: %v %q", err, list())
	}
}

// Local bans in the list, machine credential and Unblock against a
// fake local API.
func TestUnban(t *testing.T) {
	var deleted []string
	stream := `{"deleted":[],"new":[
	 {"id":1,"scope":"Ip","type":"ban","value":"203.0.113.1","duration":"3h","origin":"crowdsec","scenario":"nodusdns/dns-repeat"},
	 {"id":2,"scope":"Ip","type":"ban","value":"203.0.113.1","duration":"1h","origin":"cscli","scenario":"manual"},
	 {"id":3,"scope":"Ip","type":"ban","value":"198.51.100.9","duration":"100h","origin":"CAPI","scenario":"crowdsecurity/ssh-bf"},
	 {"id":4,"scope":"Range","type":"ban","value":"192.0.2.0/24","duration":"2h","origin":"lists","scenario":"list"}]}`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/v1/decisions/stream" && r.Header.Get("X-Api-Key") == "key":
			w.Write([]byte(stream))
		case r.URL.Path == "/v1/watchers/login" && r.Method == "POST":
			var in map[string]any
			json.NewDecoder(r.Body).Decode(&in)
			if in["machine_id"] != "nodusdns" || in["password"] != "secret" {
				w.WriteHeader(401)
				w.Write([]byte(`{"code":401,"message":"incorrect Username or Password"}`))
				return
			}
			w.Write([]byte(`{"code":200,"expire":"2030-01-01T00:00:00Z","token":"jwt"}`))
		case r.URL.Path == "/v1/decisions" && r.Method == "DELETE":
			if r.Header.Get("Authorization") != "Bearer jwt" {
				w.WriteHeader(401)
				return
			}
			deleted = append(deleted, r.URL.RawQuery)
			w.Write([]byte(`{"nbDeleted":"2"}`))
		default:
			w.WriteHeader(404)
		}
	}))
	defer srv.Close()
	st, err := store.Open(filepath.Join(t.TempDir(), "t.db"), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	m := New(st, t.TempDir())
	calls := 0
	m.IsActive = func(context.Context, string) (bool, bool) { calls++; return false, true }
	m.SetOn(t.Context(), true)
	if err := m.Save(t.Context(), srv.URL, "key"); err != nil {
		t.Fatal(err)
	}

	s := m.Status()
	if len(s.Bans) != 1 || s.Bans[0].Name() != "203.0.113.1" || s.Bans[0].Scenario != "nodusdns/dns-repeat" || s.Count != 3 {
		t.Errorf("local bans: %+v (in the list %d)", s.Bans, s.Count)
	}
	// CrowdSec on 127.0.0.1 and bouncer off: warning, asked only once
	if s.Firewall != 2 || m.Status().Firewall != 2 || calls != 1 {
		t.Errorf("firewall %d, calls %d", s.Firewall, calls)
	}

	if _, _, err := m.Unban(t.Context(), "203.0.113.1"); err != ErrNoMachine {
		t.Errorf("without credential: %v", err)
	}
	if err := m.SaveMachine(t.Context(), "nodusdns", "wrong"); err != ErrMachineRefused {
		t.Errorf("wrong password: %v", err)
	}
	for _, bad := range []string{"", "a b", "x;rm", strings.Repeat("a", 65)} {
		if m.SaveMachine(t.Context(), bad, "secret") != ErrMachine {
			t.Errorf("name %q accepted", bad)
		}
	}
	if err := m.SaveMachine(t.Context(), "nodusdns", "secret"); err != nil {
		t.Fatal(err)
	}
	// empty password = the saved one
	if err := m.SaveMachine(t.Context(), "nodusdns", ""); err != nil || m.Status().Machine != "nodusdns" {
		t.Errorf("rewrite without password: %v", err)
	}
	if _, _, err := m.Unban(t.Context(), "not-an-ip"); err != ErrUnbanIP {
		t.Errorf("wrong address: %v", err)
	}
	if ip, n, err := m.Unban(t.Context(), "::ffff:203.0.113.1"); err != nil || n != 2 || ip != "203.0.113.1" {
		t.Fatalf("unblock: %s %d %v", ip, n, err)
	}
	if ip, n, err := m.Unban(t.Context(), "192.0.2.7/24"); err != nil || n != 2 || ip != "192.0.2.0/24" {
		t.Fatalf("unblock network: %s %d %v", ip, n, err)
	}
	if strings.Join(deleted, " ") != "ip=203.0.113.1 range=192.0.2.0%2F24" {
		t.Errorf("requests: %v", deleted)
	}
	if s := m.Status(); len(s.Bans) != 0 || s.Count != 1 {
		t.Errorf("after the unblock: %+v %d", s.Bans, s.Count)
	}
	// the credential is removed with empty name and password
	if err := m.SaveMachine(t.Context(), "", ""); err != nil || m.Status().Machine != "" {
		t.Errorf("credential not removed: %v", err)
	}

	// CrowdSec on another machine: nothing is known about the bouncer
	st.SetSetting("crowdsec_url", "http://192.0.2.10:8080")
	if f := m.Status().Firewall; f != 0 {
		t.Errorf("remote CrowdSec: firewall %d", f)
	}
}
