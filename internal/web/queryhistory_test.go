package web

import (
	"bufio"
	"context"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	qhist "nodusdns/internal/modules/queryhistory"
	"nodusdns/internal/pblog"
	"nodusdns/internal/plugins"
	"nodusdns/internal/store"
)

func TestQueryHistory(t *testing.T) {
	e := newEnv(t)
	qh := qhist.Default
	qh.Setup(e.dir, func() *time.Location { return time.UTC })
	pm, err := plugins.Open(filepath.Join(e.dir, "plugins"), e.dir, plugins.Host{})
	if err != nil {
		t.Fatal(err)
	}
	defer pm.Close()
	defer qh.Stop()
	e.app.Plugins = pm
	prof, _ := e.app.Store.SaveProfile(store.Profile{Name: "Kids"})
	dev, err := e.app.Store.SaveDevice(store.Device{Name: "Tablet<b>", Ident: "tablet-aaaaaaaa", Nets: "10.0.0.7", Profile: prof, Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	if _, body := e.get(regPath); strings.Contains(body, "Registro delle richieste acceso") || !strings.Contains(body, "/settings/plugins") {
		t.Error("off: temporary page expected")
	}
	if code, _ := e.get(regPath + "/live"); code != 204 {
		t.Errorf("live when off: %d", code)
	}
	if ok, msg := e.post("/settings/plugins/query-log/enable", url.Values{}); !ok {
		t.Fatal(msg)
	}
	for i := 0; i < 200 && !qh.On(); i++ {
		time.Sleep(25 * time.Millisecond)
	}
	n := 0
	ask := func(name, why string, answer ...string) {
		n++
		q := pblog.Message{ID: fmt.Sprint(n), At: time.Now(), Device: dev, From: []byte{10, 0, 0, 7}, QName: name, QType: 1, QClass: 1, Proto: "DoT"}
		qh.Query(q, why, why != "")
		q.QueryAt, q.At, q.ServerIdentity, q.Answer = q.At, q.At.Add(3*time.Millisecond), pblog.FromResolver, answer
		if why != "" {
			q.ServerIdentity = pblog.FromLocal
		}
		qh.Answer(q)
	}
	ask("good.example.", "", "A 1.2.3.4")
	ask("ads.example.", "list")
	ask("ads.example.", "list")
	ask("=cmd.example.", "")
	ask("<script>x.example.", "")

	_, body := e.get(regPath)
	for _, w := range []string{"good.example", "ads.example", "A 1.2.3.4", "Tablet&lt;b&gt;", "lista di blocco", "Sblocca", "&lt;script&gt;x"} {
		if !strings.Contains(body, w) {
			t.Errorf("missing %q", w)
		}
	}
	if strings.Contains(body, "<script>x") || strings.Contains(body, "10.0.0.7") {
		t.Error("name not escaped, or address shown without being asked")
	}
	if _, body = e.get(regPath + "?result=blocked"); strings.Contains(body, "good.example") || strings.Count(body, "<tr data-key") != 2 {
		t.Error("blocked only")
	}
	if _, body = e.get(regPath + "?merge=1&q=ads"); strings.Count(body, "<tr data-key") != 1 || !strings.Contains(body, "×2") {
		t.Error("merged")
	}
	if _, body = e.get(regPath + "?from=never"); !strings.Contains(body, "Data non valida") {
		t.Error("wrong date accepted")
	}
	if _, body = e.get(regPath + "?temporary=1"); !strings.Contains(body, "/resolution/query-log/start") {
		t.Error("temporary log not reachable")
	}

	// export
	_, body = e.get(regPath + "/export?format=csv")
	recs, err := csv.NewReader(strings.NewReader(body)).ReadAll()
	if err != nil || len(recs) != 6 || recs[2][9] != "'=cmd.example" {
		t.Errorf("csv: %v %v", recs, err)
	}
	_, body = e.get(regPath + "/export?format=json&result=blocked")
	var js []map[string]any
	if err := json.Unmarshal([]byte(body), &js); err != nil || len(js) != 2 || js[0]["reason"] != "list" || js[0]["ms"] != 3.0 {
		t.Errorf("json: %v %s", err, body)
	}
	if _, body = e.get(regPath + "/export?format=json&q=nothing"); json.Unmarshal([]byte(body), &js) != nil || len(js) != 0 {
		t.Errorf("empty json: %s", body)
	}

	// live, over a real connection
	srv := httptest.NewServer(e.h)
	defer srv.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, "GET", srv.URL+regPath+"/live?q=example&result=blocked", nil)
	req.AddCookie(&http.Cookie{Name: cookieName, Value: e.cookie})
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	sc := bufio.NewScanner(res.Body)
	sc.Buffer(nil, 1<<20)
	next := func() (string, []struct{ Key, HTML string }) {
		var ev string
		var rows []struct{ Key, HTML string }
		for sc.Scan() {
			if s, ok := strings.CutPrefix(sc.Text(), "event: "); ok {
				ev = s
			} else if s, ok := strings.CutPrefix(sc.Text(), "data: "); ok {
				json.Unmarshal([]byte(s), &rows)
				return ev, rows
			}
		}
		return "", nil
	}
	if ev, rows := next(); ev != "start" || len(rows) != 2 {
		t.Errorf("live start: %s %v", ev, rows)
	}
	ask("other.example.", "")
	ask("late.example.", "personal")
	if ev, rows := next(); ev != "rows" || len(rows) != 1 || !strings.Contains(rows[0].HTML, "late.example") {
		t.Errorf("live rows: %s %v", ev, rows)
	}

	// unblock: for the profile, for the network
	if _, body = e.get(regPath + "/domain?name=ads.example&why=list&device=" + fmt.Sprint(dev)); !strings.Contains(body, "Sblocca per il profilo Kids") || !strings.Contains(body, "Sblocca per tutta la rete") {
		t.Error("unblock page")
	}
	if _, body = e.get(regPath + "/domain?name=ads.example&why=profile&device=" + fmt.Sprint(dev)); strings.Contains(body, "Sblocca per tutta la rete") {
		t.Error("an exception of the network does not beat the profile")
	}
	if ok, msg := e.post(regPath+"/allow", url.Values{"name": {"ads.example"}, "profile": {fmt.Sprint(prof)}}); !ok {
		t.Error(msg)
	}
	if p, _ := e.app.Store.Profile(prof); !slices.Contains(p.Rules.Allow, "ads.example") {
		t.Error("exception not in the profile")
	}
	if ok, msg := e.post(regPath+"/allow", url.Values{"name": {"ads.example"}}); !ok {
		t.Error(msg)
	}
	if l, _ := e.app.Store.Custom("allow"); !slices.Contains(l, "ads.example") {
		t.Error("exception not in the network")
	}

	// settings: they apply at once
	set := url.Values{"days": {"15"}, "mb": {"900"}, "answers": {"1"}, "who": {"skip"}, "dev": {fmt.Sprint(dev)}}
	if ok, msg := e.post(regPath+"/settings", set); !ok {
		t.Fatal(msg)
	}
	ask("skipped.example.", "list")
	if _, body = e.get(regPath + "?q=skipped"); strings.Contains(body, "skipped.example</a>") {
		t.Error("excluded device recorded")
	}
	if c := e.app.histConf(); c.Days != 15 || c.MaxMB != 900 || c.SaveIP || len(c.Skip) != 1 {
		t.Errorf("configuration: %+v", c)
	}
	for _, bad := range []url.Values{{"days": {"3"}, "mb": {"500"}, "who": {"all"}}, {"days": {"7"}, "mb": {"5"}, "who": {"all"}}, {"days": {"7"}, "mb": {"500"}, "who": {"only"}}} {
		if ok, _ := e.post(regPath+"/settings", bad); ok {
			t.Errorf("accepted %v", bad)
		}
	}

	// read-only users: the notice, not the rows
	ve := &env{t: t, h: e.h, app: e.app, cookie: e.addUser("granny", store.RoleViewer)}
	if _, body = ve.get("/"); !strings.Contains(body, "Registro delle richieste acceso") || strings.Contains(body, "Nessuna richiesta registrata") {
		t.Error("notice missing")
	}
	for _, p := range []string{"", "/live", "/export?format=csv", "/domain?name=ads.example"} {
		if code, _ := ve.get(regPath + p); code != 403 {
			t.Errorf("read-only on %q: %d", p, code)
		}
	}

	// off, keeping; then the files are deleted
	if ok, msg := e.post(regPath+"/off", url.Values{"wipe": {"0"}}); !ok || qh.On() {
		t.Error("turn off:", msg)
	}
	if ev, _ := next(); ev != "off" {
		t.Errorf("live view after turning off: %q", ev)
	}
	if _, body = e.get(regPath + "?saved=1"); !strings.Contains(body, "good.example") {
		t.Error("the saved requests must stay")
	}
	if ok, _ := e.post(regPath+"/delete", url.Values{}); !ok || qh.Status().Days != 0 {
		t.Error("not deleted")
	}
	time.Sleep(300 * time.Millisecond) // background round
}

// The disk almost full: the page says it and still shows the saved requests.
func TestQueryHistoryLowDisk(t *testing.T) {
	e := newEnv(t)
	free := uint64(10 << 30)
	qh := &qhist.Module{Free: func(string) (uint64, uint64, error) { return free, 20 << 30, nil }}
	qh.Setup(e.dir, func() *time.Location { return time.UTC })
	defer qh.Stop()
	e.app.History = qh
	n := 0
	ask := func(name string) {
		n++
		q := pblog.Message{ID: fmt.Sprint(n), At: time.Now(), QName: name, QType: 1, QClass: 1, Proto: "DoT"}
		qh.Query(q, "", false)
		q.ServerIdentity = pblog.FromResolver
		qh.Answer(q)
	}
	round := func() {
		if _, err := qh.Tick(t.Context(), plugins.Input{}); err != nil {
			t.Fatal(err)
		}
	}
	const banner = "Il disco del server è quasi pieno"
	round()
	ask("saved.example.")
	if _, body := e.get(regPath); strings.Contains(body, banner) || !strings.Contains(body, "saved.example") {
		t.Error("banner with a free disk, or row missing")
	}
	free = 400 << 20
	round()
	ask("lost.example.")
	_, body := e.get(regPath)
	for _, w := range []string{banner, "500 MB", "700 MB", "Richieste non salvate da quando il registro è acceso:", "saved.example"} {
		if !strings.Contains(body, w) {
			t.Errorf("missing %q", w)
		}
	}
	if strings.Contains(body, "lost.example") {
		t.Error("row saved with the disk almost full")
	}
}
