package outbound

import (
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
)

func TestProxy(t *testing.T) {
	// a fake proxy: it answers instead of the site
	var seen, login string
	px := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen, login = r.URL.String(), r.Header.Get("Proxy-Authorization")
		io.WriteString(w, "from proxy")
	}))
	defer px.Close()
	home := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "direct") }))
	defer home.Close()

	dir := t.TempDir()
	p, err := Open(dir)
	if err != nil || p.URL() != nil {
		t.Fatal(p, err)
	}
	addr := strings.Replace(px.URL, "http://", "http://alice:secret@", 1)
	u, err := Parse(addr)
	if err != nil {
		t.Fatal(err)
	}
	if err := Try(t.Context(), u, "http://lists.example.com/"); err != nil {
		t.Fatal(err)
	}
	if err := p.Set(u); err != nil {
		t.Fatal(err)
	}
	if st, _ := os.Stat(p.path); st.Mode().Perm() != 0o600 {
		t.Errorf("proxy.conf readable by others: %v", st.Mode())
	}
	p, _ = Open(dir)
	if strings.Contains(p.Redacted(), "secret") || !strings.Contains(p.Redacted(), "xxxxx") {
		t.Errorf("password in sight: %s", p.Redacted())
	}
	if same, err := p.Merge(p.Redacted()); err != nil || same.String() != addr {
		t.Errorf("password lost when saving again: %v %v", same, err)
	}
	cl := &http.Client{Transport: p.Transport()}
	get := func(u string) string {
		r, err := cl.Get(u)
		if err != nil {
			return err.Error()
		}
		defer r.Body.Close()
		b, _ := io.ReadAll(r.Body)
		return string(b)
	}
	if got := get("http://lists.example.com/a.txt"); got != "from proxy" || seen != "http://lists.example.com/a.txt" || !strings.HasPrefix(login, "Basic ") {
		t.Errorf("%q %q %q", got, seen, login)
	}
	if got := get(home.URL); got != "direct" {
		t.Errorf("home address went through the proxy: %q", got)
	}
	p.Set(nil)
	if _, err := os.Stat(p.path); err == nil || p.URL() != nil {
		t.Error("proxy not removed")
	}
	for _, bad := range []string{"10.0.0.5:3128", "ftp://x:1", "http://proxy", "http://proxy:1/abc", "http://mi ki:secret@x:1"} {
		if _, err := Parse(bad); err == nil || strings.Contains(err.Error(), "secret") {
			t.Errorf("%q: %v", bad, err)
		}
	}
}
