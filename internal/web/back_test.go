package web

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

// Without JavaScript the message travels in the address: it must be before the
// fragment, otherwise the browser keeps it for itself and the page shows nothing.
func TestBackFragment(t *testing.T) {
	for _, c := range []struct{ path, msg, want string }{
		{"/x", "", "/x"},
		{"/x#a", "", "/x#a"},
		{"/x", "Saved.", "/x?msg=Saved."},
		{"/x?p=1", "Saved.", "/x?p=1&msg=Saved."},
		{csPath, "Saved.", secPath + "?msg=Saved.#crowdsec"},
		{csPath, "Error: no", secPath + "?msg=Error%3A+no&err=1#crowdsec"},
		{"/x?p=1#a", "Saved.", "/x?p=1&msg=Saved.#a"},
	} {
		rec := httptest.NewRecorder()
		back(rec, httptest.NewRequest("POST", "/", nil), c.path, c.msg)
		if got := rec.Header().Get("Location"); rec.Code != http.StatusSeeOther || got != c.want {
			t.Errorf("back(%q, %q) = %d %q, want %q", c.path, c.msg, rec.Code, got, c.want)
		}
	}
}
