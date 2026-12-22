package realip

import (
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
)

func nets(s string) Nets { return func() []netip.Prefix { return ParseNets(s) } }

func TestHandler(t *testing.T) {
	h := Handler(nets("10.0.0.0/8 127.0.0.1/32 fd00::1/128"), http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "%s|%v|%v|%s", r.RemoteAddr, Secure(r), Forwarded(r), r.Header.Get("X-Forwarded-For"))
	}))
	for _, c := range []struct{ peer, xff, proto, want string }{
		{"192.168.1.5:99", "1.2.3.4", "https", "192.168.1.5:99|false|false|"}, // not trusted: ignored
		{"10.0.0.1:99", "1.2.3.4", "https", "1.2.3.4:0|true|true|1.2.3.4"},
		{"10.0.0.1:99", "6.6.6.6, 1.2.3.4", "http", "1.2.3.4:0|false|true|6.6.6.6, 1.2.3.4"}, // 6.6.6.6 was written by the client
		{"10.0.0.1:99", "1.2.3.4, 10.0.0.7", "https", "1.2.3.4:0|true|true|1.2.3.4, 10.0.0.7"},
		{"10.0.0.1:99", "1.2.3.4, nosuch", "https", "10.0.0.1:99|true|true|1.2.3.4, nosuch"},
		{"10.0.0.1:99", "", "", "10.0.0.1:99|false|true|"},
		{"[fd00::1]:99", "2001:db8::5", "https", "[2001:db8::5]:0|true|true|2001:db8::5"},
		{"10.0.0.1:99", "1.2.3.4:5678", "http,https", "1.2.3.4:0|true|true|1.2.3.4:5678"},
	} {
		r := httptest.NewRequest("GET", "/", nil)
		r.RemoteAddr = c.peer
		if c.xff != "" {
			r.Header.Set("X-Forwarded-For", c.xff)
		}
		if c.proto != "" {
			r.Header.Set("X-Forwarded-Proto", c.proto)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if got := w.Body.String(); got != c.want {
			t.Errorf("%+v:\n%s", c, got)
		}
	}
}

func TestListener(t *testing.T) {
	var trusted atomic.Value
	trusted.Store("127.0.0.1/32")
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h, _, _ := net.SplitHostPort(r.RemoteAddr)
		io.WriteString(w, h)
	})}
	go srv.Serve(Listener(l, func() []netip.Prefix { return ParseNets(trusted.Load().(string)) }))
	defer srv.Close()
	ask := func(head string) string {
		c, err := net.Dial("tcp", l.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		io.WriteString(c, head+"GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
		b, _ := io.ReadAll(c)
		_, body, _ := strings.Cut(string(b), "\r\n\r\n")
		return body
	}
	v2 := string(sigV2) + "\x21\x11\x00\x0f\x05\x06\x07\x08\x7f\x00\x00\x01\x10\x00\x00\x50\x04\x00\x00" // with a trailing TLV
	v26 := string(sigV2) + "\x21\x21\x00\x24" + string(netip.MustParseAddr("2001:db8::9").AsSlice()) + strings.Repeat("\x00", 16) + "\x10\x00\x00\x50"
	for head, want := range map[string]string{
		"": "127.0.0.1",
		"PROXY TCP4 1.2.3.4 127.0.0.1 1111 80\r\n":   "1.2.3.4",
		"PROXY TCP6 2001:db8::7 ::1 1111 80\r\n":     "2001:db8::7",
		"PROXY UNKNOWN\r\n":                          "127.0.0.1",
		"PROXY TCP4 bogus 127.0.0.1 1111 80\r\n":     "",
		"PROXY " + strings.Repeat("x", 200) + "\r\n": "",
		v2:                                 "5.6.7.8",
		v26:                                "2001:db8::9",
		string(sigV2) + "\x20\x00\x00\x00": "127.0.0.1",
	} {
		if want == "" {
			want = "400 Bad Request"
		}
		if got := ask(head); got != want {
			t.Errorf("%q: %q, want %q", head, got, want)
		}
	}
	trusted.Store("10.0.0.1/32") // no longer trusted: the PROXY line is just a bad request
	if got := ask("PROXY TCP4 1.2.3.4 127.0.0.1 1111 80\r\n"); strings.Contains(got, "1.2.3.4") {
		t.Errorf("trusted an untrusted proxy: %q", got)
	}
}
