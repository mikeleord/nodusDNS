package main

import (
	"net"
	"net/http"
	"net/http/httptest"
	"nodusdns/internal/auth"
	"testing"
)

func TestHTTPSRedirect(t *testing.T) {
	h := httpsRedirect(func(*http.Request) string { return "https://dnsbox:8453/" }, http.NotFound)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest("GET", "http://dnsbox:8090/blocklist?x=1", nil))
	if w.Code != http.StatusMovedPermanently || w.Header().Get("Location") != "https://dnsbox:8453/blocklist?x=1" {
		t.Fatalf("redirect: %d %q", w.Code, w.Header().Get("Location"))
	}
	w = httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest("GET", "http://dnsbox/.well-known/acme-challenge/abc", nil))
	if w.Code != http.StatusNotFound {
		t.Fatalf("acme: %d", w.Code)
	}
}

func TestRandomPassword(t *testing.T) {
	seen := map[string]bool{}
	for i := 0; i < 50; i++ {
		pw := randomPassword()
		if len(pw) != 23 || seen[pw] {
			t.Fatalf("password %q", pw)
		}
		if err := auth.CheckPassword(pw, "admin"); err != nil {
			t.Fatalf("%q: %v", pw, err)
		}
		seen[pw] = true
	}
}

func TestUDPListening(t *testing.T) {
	c, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Skip(err)
	}
	defer c.Close()
	if !udpListening(c.LocalAddr().(*net.UDPAddr).Port) {
		t.Fatal("listening port not found")
	}
}
