package web

import (
	"net/http/httptest"
	"strings"
	"testing"

	"nodusdns/internal/store"
)

func TestHomeAssistantDownload(t *testing.T) {
	e := newEnv(t)
	code, body := e.get("/settings/security")
	if code != 200 || !strings.Contains(body, haZipPath) {
		t.Fatalf("Home Assistant button missing (%d)", code)
	}
	rec := httptest.NewRecorder()
	e.h.ServeHTTP(rec, e.req("GET", haZipPath, nil))
	if rec.Code != 200 || rec.Header().Get("Content-Type") != "application/zip" ||
		!strings.HasPrefix(rec.Body.String(), "PK") ||
		!strings.Contains(rec.Header().Get("Content-Disposition"), "nodusdns-homeassistant-") {
		t.Errorf("zip: %d %v", rec.Code, rec.Header())
	}
	// also at the bottom of the left menu, but only for admins
	if _, body := e.get("/"); !strings.Contains(body, `href="`+haZipPath+`" class="foot-ha"`) {
		t.Error("menu item missing")
	}
	viewer := &env{t: t, h: e.h, app: e.app, cookie: e.addUser("granny", store.RoleViewer)}
	if _, body := viewer.get("/"); strings.Contains(body, haZipPath) {
		t.Error("menu item also for read-only")
	}
	// without access to the panel it cannot be downloaded
	rec = httptest.NewRecorder()
	e.h.ServeHTTP(rec, httptest.NewRequest("GET", haZipPath, nil))
	if rec.Code == 200 {
		t.Error("zip without sign-in")
	}
}
