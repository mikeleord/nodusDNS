package web

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// endless counts what is read from an upload that never ends.
type endless struct{ n int64 }

func (e *endless) Read(p []byte) (int, error) {
	for i := range p {
		p[i] = 'x'
	}
	e.n += int64(len(p))
	return len(p), nil
}

// Without an account nobody can send more than a short form.
func TestPublicFormLimit(t *testing.T) {
	head := "--b\r\nContent-Disposition: form-data; name=\"f\"; filename=\"f\"\r\n\r\n"
	try := func(e *env, path, ctype, start string) {
		t.Helper()
		body := &endless{}
		r := httptest.NewRequest("POST", path, io.MultiReader(strings.NewReader(start), body))
		r.Header.Set("Content-Type", ctype)
		r.Header.Set("Origin", "http://example.com")
		rec := httptest.NewRecorder()
		e.h.ServeHTTP(rec, r)
		if rec.Code != http.StatusRequestEntityTooLarge {
			t.Errorf("%s %s: %d", path, ctype, rec.Code)
		}
		if body.n > 2*maxPublicForm {
			t.Errorf("%s: %d bytes read", path, body.n)
		}
	}
	e := newEnv(t)
	for _, p := range []string{"/login", twoFALogin, "/login/language", "/logout"} {
		try(e, p, "multipart/form-data; boundary=b", head)
		try(e, p, "application/x-www-form-urlencoded", "username=")
	}
	try(newBare(t), "/setup", "multipart/form-data; boundary=b", head)
}
