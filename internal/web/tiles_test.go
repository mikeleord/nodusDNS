package web

import (
	"net/url"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"nodusdns/internal/plugins"
)

// Official module resources: off no tile, on the tile with
// CPU, RAM and network on the dashboard, off it disappears again.
func TestResourcesTile(t *testing.T) {
	e := newEnv(t)
	pm, err := plugins.Open(filepath.Join(e.dir, "plugins"), e.dir, plugins.Host{})
	if err != nil {
		t.Fatal(err)
	}
	defer pm.Close()
	e.app.Plugins = pm
	if _, body := e.get("/settings/plugins"); !strings.Contains(body, "Risorse del server") {
		t.Fatal("the module is not on the Plugins page")
	}
	if _, body := e.get("/"); strings.Contains(body, "Risorse del server") {
		t.Fatal("tile with the module off")
	}
	if ok, msg := e.post("/settings/plugins/resources/enable", url.Values{}); !ok {
		t.Fatalf("turn on: %s", msg)
	}
	_, body := e.get("/")
	for _, want := range []string{"Risorse del server", "<span>CPU</span>", "<span>RAM</span>", "servizi nodusDNS"} {
		if !strings.Contains(body, want) {
			t.Errorf("dashboard without %q", want)
		}
	}
	if ok, msg := e.post("/settings/plugins/resources/disable", url.Values{}); !ok {
		t.Fatalf("turn off: %s", msg)
	}
	if _, body := e.get("/"); strings.Contains(body, "Risorse del server") {
		t.Error("tile left after turning off")
	}
	time.Sleep(500 * time.Millisecond) // background round
}

func TestSpark(t *testing.T) {
	got := spark(plugins.TileLine{X: []float64{0, 0.5, -1, 1}, Y: []float64{0, 1, 0, 0.5}})
	if len(got) != 2 || got[0] != "0.0,46.0 150.0,2.0" || got[1] != "300.0,24.0" {
		t.Errorf("%q", got)
	}
}
