package web

import (
	"strings"
	"testing"

	"nodusdns/internal/edition"
)

// The edition shows everywhere; the roles are only administrator and read only.
func TestEdition(t *testing.T) {
	e := newEnv(t)
	badge := `<div class="ed ed-` + edition.ID() + `"`
	for _, p := range []string{"/", "/settings"} {
		code, body := e.get(p)
		if code != 200 || !strings.Contains(body, badge) || !strings.Contains(body, edition.Product+" "+edition.Version) || !strings.Contains(body, edition.Product+" "+edition.Name()+" · ") {
			t.Errorf("%s: edition %q not visible", p, edition.Name())
		}
	}
	ok, _ := e.post("/settings/users/add", map[string][]string{"username": {"cli"}, "password": {"horse-battery-9x"}, "role": {"superuser"}})
	if ok {
		t.Error("unknown role accepted")
	}
	e.cookie = ""
	_, body := e.get("/login")
	if !strings.Contains(body, badge) {
		t.Error("edition missing on the sign-in page")
	}
	if strings.Contains(body, edition.Version) {
		t.Error("version visible to people not signed in")
	}
}
