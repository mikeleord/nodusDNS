package web

import (
	"net/http/httptest"
	"strings"
	"testing"

	"nodusdns/internal/store"
)

// Settings › Watched devices: adding, checks, threshold, alert
// on the dashboard, read only for whoever is not an administrator.
func TestWatchPage(t *testing.T) {
	e := newEnv(t)
	if code, body := e.get("/settings/watched"); code != 200 || !strings.Contains(body, "Nessun dispositivo seguito.") {
		t.Fatalf("page: %d", code)
	}
	add := func(name, ip, kind, hours string) bool {
		ok, _ := e.post("/settings/watched/add", map[string][]string{"name": {name}, "ip": {ip}, "kind": {kind}, "hours": {hours}})
		return ok
	}
	if !add("Tablet Anna", "192.168.1.50", "child", "") || !add("Toby phone", "::ffff:192.168.1.51", "teen", "12") {
		t.Fatal("addition refused")
	}
	for _, bad := range [][4]string{{"", "192.168.1.52", "child", ""}, {"X", "nonip", "child", ""},
		{"X", "127.0.0.1", "child", ""}, {"X", "192.168.1.53", "adult", ""}, {"X", "192.168.1.54", "child", "999"},
		{"Duplicate", "192.168.1.50", "child", ""}} {
		if add(bad[0], bad[1], bad[2], bad[3]) {
			t.Errorf("accepted %v", bad)
		}
	}
	devs, _ := e.app.Store.WatchDevices()
	if len(devs) != 2 || devs[1].IP != "192.168.1.51" || devs[1].Hours != 12 || devs[0].Hours != 0 {
		t.Fatalf("saved: %+v", devs)
	}
	if ok, _ := e.post("/settings/watched/threshold", map[string][]string{"hours": {"36"}}); !ok || e.app.Store.WatchHours() != 36 {
		t.Fatal("default threshold not saved")
	}
	if _, body := e.get("/settings/watched"); !strings.Contains(body, `placeholder="36"`) || !strings.Contains(body, "Toby phone") {
		t.Error("threshold or device not shown")
	}
	// turn off the alert of the phone
	if ok, _ := e.post("/settings/watched/update", map[string][]string{"id": {itoa(devs[1].ID)}, "hours": {"12"}}); !ok {
		t.Fatal("update refused")
	}
	devs, _ = e.app.Store.WatchDevices()
	if devs[1].Enabled || !devs[0].Enabled {
		t.Fatalf("on/off: %+v", devs)
	}
	// alert sent: stripe on every page
	e.app.Store.SetWatchAlerted(devs[0].ID, true)
	if _, body := e.get("/"); !strings.Contains(body, "Nessuna richiesta DNS da troppe ore:") || !strings.Contains(body, "<b>Tablet Anna</b>") {
		t.Error("banner strip missing on the dashboard")
	}
	// read only: sees, does not change
	e.cookie = e.addUser("granny", store.RoleViewer)
	if code, _ := e.get("/settings/watched"); code != 200 {
		t.Errorf("read-only: page %d", code)
	}
	if add("Other", "192.168.1.70", "child", "") {
		t.Error("read-only added a device")
	}
	e.cookie = e.addUser("admin2", store.RoleAdmin)
	if ok, _ := e.post("/settings/watched/delete", map[string][]string{"id": {itoa(devs[0].ID)}}); !ok {
		t.Fatal("remove refused")
	}
	if n := e.app.Store.SilentDevices(); len(n) != 0 {
		t.Errorf("still silent: %v", n)
	}
}

func TestWatchFromList(t *testing.T) {
	e := newEnv(t)
	dev, _ := e.app.Store.SaveDevice(store.Device{Name: "Anna's phone", Ident: "phone-aaaaaaaa", Enabled: true})
	if _, body := e.get("/settings/watched"); !strings.Contains(body, `<option value="`+itoa(dev)+`">Anna&#39;s phone`) {
		t.Fatal("device not in the menu")
	}
	add := func(id string) bool {
		ok, _ := e.post("/settings/watched/add", map[string][]string{"device": {id}, "kind": {"teen"}, "hours": {""}})
		return ok
	}
	if add("999") || !add(itoa(dev)) || add(itoa(dev)) {
		t.Fatal("unknown device accepted, or right one refused, or watched twice")
	}
	_, body := e.get("/settings/watched")
	if strings.Contains(body, `<option value="`+itoa(dev)+`">`) || !strings.Contains(body, `href="/devices/d/`+itoa(dev)) || strings.Contains(body, "dev:") {
		t.Error("list after adding")
	}
	e.h.ServeHTTP(httptest.NewRecorder(), e.req("POST", "/devices/d/"+itoa(dev)+"/delete", nil))
	if l, _ := e.app.Store.WatchDevices(); len(l) != 0 {
		t.Errorf("deleted device still watched: %+v", l)
	}
}
