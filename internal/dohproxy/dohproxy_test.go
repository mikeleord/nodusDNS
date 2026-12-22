package dohproxy

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"golang.org/x/net/http2"
	"golang.org/x/net/http2/h2c"
)

func TestProxy(t *testing.T) {
	var gotXFF, gotURI, gotProto, gotBody string
	backend := httptest.NewServer(h2c.NewHandler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotXFF, gotURI, gotProto = r.Header.Get("X-Forwarded-For"), r.URL.RequestURI(), r.Proto
		b, _ := io.ReadAll(r.Body)
		gotBody = string(b)
		w.Header().Set("Content-Type", "application/dns-message")
		w.Header().Set("Cache-Control", "max-age=60")
		w.Header().Set("X-Internal", "no")
		w.Write([]byte("answer"))
	}), &http2.Server{}))
	defer backend.Close()
	p := New(strings.TrimPrefix(backend.URL, "http://"))
	page := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("page")) })
	h := p.Wrap(page)

	// GET with a path after /dns-query; the client's X-Forwarded-For is ignored
	r := httptest.NewRequest("GET", "https://dns.test/dns-query/home/tel?dns=AAAB", nil)
	r.RemoteAddr = "192.0.2.7:5555"
	r.Header.Set("X-Forwarded-For", "10.0.0.1")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != 200 || w.Body.String() != "answer" || w.Header().Get("Content-Type") != "application/dns-message" {
		t.Fatalf("GET: %d %q", w.Code, w.Body.String())
	}
	if gotXFF != "192.0.2.7" || gotURI != "/dns-query/home/tel?dns=AAAB" || gotProto != "HTTP/2.0" {
		t.Fatalf("to the backend: xff=%q uri=%q proto=%q", gotXFF, gotURI, gotProto)
	}
	if w.Header().Get("X-Internal") != "" || w.Header().Get("Cache-Control") != "max-age=60" {
		t.Fatal("answer headers")
	}
	// POST
	r = httptest.NewRequest("POST", "https://dns.test/dns-query", strings.NewReader("question"))
	r.Header.Set("Content-Type", "application/dns-message")
	w = httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != 200 || gotBody != "question" {
		t.Fatalf("POST: %d %q", w.Code, gotBody)
	}
	// too large, wrong method, other pages
	r = httptest.NewRequest("POST", "https://dns.test/dns-query", strings.NewReader(strings.Repeat("x", MaxMsg+1)))
	w = httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("large: %d", w.Code)
	}
	w = httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest("PUT", "https://dns.test/dns-query", nil))
	if w.Code != http.StatusMethodNotAllowed {
		t.Fatalf("PUT: %d", w.Code)
	}
	for _, path := range []string{"/", "/dns-queryx", "/login"} {
		w = httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest("GET", "https://dns.test"+path, nil))
		if w.Body.String() != "page" {
			t.Fatalf("%s does not go to the page", path)
		}
	}
	// dnsdist off
	w = httptest.NewRecorder()
	New("127.0.0.1:1").Wrap(page).ServeHTTP(w, httptest.NewRequest("GET", "https://dns.test/dns-query?dns=AAAB", nil))
	if w.Code != http.StatusBadGateway {
		t.Fatalf("dnsdist off: %d", w.Code)
	}
}

func TestProbe(t *testing.T) {
	backend := httptest.NewServer(h2c.NewHandler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte{0, 0, 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0})
	}), &http2.Server{}))
	defer backend.Close()
	if err := New(strings.TrimPrefix(backend.URL, "http://")).Probe(t.Context(), "localhost"); err != nil {
		t.Fatal(err)
	}
	if err := New("127.0.0.1:1").Probe(t.Context(), "localhost"); err == nil {
		t.Fatal("dnsdist off but the check succeeded")
	}
}
