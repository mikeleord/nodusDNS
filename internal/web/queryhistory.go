package web

// Resolution › Query log when the «Query log» module is on
// (internal/modules/queryhistory): history from the files, live view from
// memory, export, unblocking and settings. Only administrators see it.

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"nodusdns/internal/filter"
	"nodusdns/internal/i18n"
	qhist "nodusdns/internal/modules/queryhistory"
	"nodusdns/internal/pblog"
	"nodusdns/internal/stats"
	"nodusdns/internal/store"
)

const (
	histTime  = "2006-01-02T15:04" // <input type="datetime-local">
	histMinMB = 50
	histMaxMB = 100000
	liveLimit = 30 * time.Minute // then the page connects again: the session is checked again
)

var (
	histSizes = []int{25, 50, 100, 500}

	// whyNames: why a request was blocked.
	whyNames = map[string]string{
		"list":     i18n.N("blocklist"),
		"personal": i18n.N("personal rule or service"),
		"profile":  i18n.N("profile of the device"),
		"plugin":   i18n.N("plugin"),
		"bypass":   i18n.N("anti-bypass"),
		"cname":    i18n.N("alias of a blocked domain"),
		"rebind":   i18n.N("private address in the answer"),
	}
	rcodeNames = []string{"NOERROR", "FORMERR", "SERVFAIL", "NXDOMAIN", "NOTIMP", "REFUSED"}
	classNames = map[uint32]string{1: "IN", 3: "CH", 4: "HS", 255: "ANY"}
	histTypes  = []uint32{1, 28, 5, 65, 64, 12, 15, 16, 33, 2, 6, 43, 48, 257, 255}
	histProtos = []string{"DNS", "DNS TCP", "DoT", "DoH", "DoH3", "DoQ", "DNSCrypt"}
)

func rcodeName(n uint32) string {
	if int(n) < len(rcodeNames) {
		return rcodeNames[n]
	}
	return fmt.Sprintf("RCODE%d", n)
}

func typeName(n uint32) string {
	if s := stats.TypeName(n); s != "other" {
		return s
	}
	return fmt.Sprintf("TYPE%d", n)
}

func className(n uint32) string {
	if s := classNames[n]; s != "" {
		return s
	}
	return fmt.Sprintf("CLASS%d", n)
}

type opt struct {
	Value, Name string
	On          bool
}

// histRow: a row of the table, ready to be shown.
type histRow struct {
	qhist.Row
	Key       string // the same for the repeated requests
	When      string
	FirstWhen string
	Client    string // empty = not recognised
	Gone      bool   // the device was deleted
	TypeName  string
	ClassName string
	RName     string // empty = no answer
	WhyName   string
	Local     bool // answered without the resolver
	Ms        int64
}

type histData struct {
	Status  qhist.Status
	Space   string
	Conf    qhist.Config
	Days    []int
	Who     string // all, only, skip
	Devices []opt
	Rows    []histRow
	Err     string

	// filter
	Live, Merge             bool
	Q, Result, From, To, IP string
	More                    bool // some filter of the second line is set
	FDev, FType, FClass     []opt
	FProto, FRCode, FSize   []opt
	LiveURL, SwitchURL      string
	CSV, JSON               string
	Older, Newest           string
	Day, PrevDay, NextDay   string // merged view
	PrevName, NextName      string
}

// histName: names of the devices, by id.
func (a *App) histNames() map[int64]string {
	names := map[int64]string{}
	devs, _ := a.Store.Devices()
	for _, x := range devs {
		names[x.ID] = x.Name
	}
	return names
}

func (a *App) histRow(r qhist.Row, names map[int64]string) histRow {
	loc := a.Devices.Location()
	today := time.Now().In(loc).Format("2006-01-02")
	when := func(t time.Time) string {
		if t = t.In(loc); t.Format("2006-01-02") == today {
			return t.Format("15:04:05")
		}
		return t.Format("2006-01-02 15:04:05")
	}
	h := histRow{Row: r, When: when(r.At), Client: names[r.Device], TypeName: typeName(r.Type), ClassName: className(r.Class),
		WhyName: whyNames[r.Why], Local: r.From == pblog.FromLocal, Ms: r.Took.Milliseconds()}
	h.Gone = r.Device != 0 && h.Client == ""
	if r.N > 1 {
		h.FirstWhen = when(r.First)
	}
	if r.From != "" {
		h.RName = rcodeName(r.RCode)
	}
	h.Key = fmt.Sprintf("%d|%s|%s|%d|%t|%s|%s|%d", r.Device, r.IP, r.Name, r.Type, r.Blocked, r.Why, r.From, r.RCode)
	return h
}

// histFilter: the filter written in the address.
func (a *App) histFilter(v url.Values) (f qhist.Filter, bad string) {
	loc := a.Devices.Location()
	date := func(k string) time.Time {
		s := strings.TrimSpace(v.Get(k))
		if s == "" {
			return time.Time{}
		}
		t, err := time.ParseInLocation(histTime, s, loc)
		if err != nil {
			bad = i18n.N("Invalid date")
		}
		return t
	}
	f.From, f.To = date("from"), date("to")
	if q := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(v.Get("q"))), "."); strings.HasPrefix(q, "*.") {
		f.Domain = q
	} else {
		f.Contains = q
	}
	num := func(k string) *uint32 {
		n, err := strconv.ParseUint(v.Get(k), 10, 16)
		if err != nil {
			return nil
		}
		x := uint32(n)
		return &x
	}
	if n, err := strconv.ParseInt(v.Get("device"), 10, 64); err == nil {
		f.Device = &n
	}
	if n := num("type"); n != nil {
		f.Type = *n
	}
	if n := num("class"); n != nil {
		f.Class = *n
	}
	f.RCode, f.Proto = num("rcode"), v.Get("proto")
	if s := strings.TrimSpace(v.Get("ip")); s != "" {
		ip, err := netip.ParseAddr(s)
		if err != nil {
			bad = i18n.N("Invalid IP address")
		}
		f.IP = ip
	}
	yes, no := true, false
	switch v.Get("result") {
	case "blocked":
		f.Blocked = &yes
	case "allowed":
		f.Blocked = &no
	case "problems":
		f.Problems = true
	}
	return f, bad
}

// histURL: the same filter with something changed ("" removes).
func histURL(path string, v url.Values, change ...string) string {
	q := url.Values{}
	for _, k := range []string{"q", "device", "result", "type", "class", "proto", "rcode", "ip", "from", "to", "size", "merge", "live", "saved"} {
		if s := v.Get(k); s != "" {
			q.Set(k, s)
		}
	}
	for i := 0; i+1 < len(change); i += 2 {
		if change[i+1] == "" {
			q.Del(change[i])
		} else {
			q.Set(change[i], change[i+1])
		}
	}
	if len(q) == 0 {
		return path
	}
	return path + "?" + q.Encode()
}

func (a *App) histPage(w http.ResponseWriter, r *http.Request) {
	v := r.URL.Query()
	st := a.History.Status()
	d := histData{Status: st, Space: sizeText(st.Bytes), Conf: a.histConf(), Days: qhist.Days, Who: "all",
		Live: v.Get("live") == "1" && st.On, Merge: v.Get("merge") == "1",
		Q: strings.TrimSpace(v.Get("q")), Result: v.Get("result"), From: v.Get("from"), To: v.Get("to"), IP: strings.TrimSpace(v.Get("ip"))}
	names := a.histNames()
	d.fill(v, a, names)

	f, bad := a.histFilter(v)
	d.Err = bad
	d.CSV = histURL(regPath+"/export", v, "live", "", "merge", "", "size", "", "format", "csv")
	d.JSON = histURL(regPath+"/export", v, "live", "", "merge", "", "size", "", "format", "json")
	d.LiveURL = histURL(regPath+"/live", v, "live", "", "size", "", "from", "", "to", "")
	d.SwitchURL = histURL(regPath, v, "live", map[bool]string{false: "1"}[d.Live])
	if bad == "" && !d.Live {
		if err := a.histRead(&d, v, f, names); err != nil {
			log.Printf("query log: %v", err)
			d.Err = err.Error()
		}
	}
	w.Header().Set("Cache-Control", "no-store")
	a.renderTpl(w, r, "resolution", "queryhistory", "Log", d)
}

// histRead: the rows of the page and the links to the other pages.
func (a *App) histRead(d *histData, v url.Values, f qhist.Filter, names map[int64]string) error {
	size := 50
	for _, o := range d.FSize {
		if o.On {
			size, _ = strconv.Atoi(o.Value)
		}
	}
	var rows []qhist.Row
	var err error
	if d.Merge {
		day := a.History.Today()
		if !f.From.IsZero() {
			day = time.Date(f.From.Year(), f.From.Month(), f.From.Day(), 0, 0, 0, 0, f.From.Location())
		}
		skip, _ := strconv.Atoi(v.Get("skip"))
		skip = max(skip, 0)
		rows, err = a.History.Merge(day, f, skip, size+1)
		link := func(n int) (string, string) {
			x := day.AddDate(0, 0, n)
			return histURL(regPath, v, "from", x.Format(histTime), "to", x.AddDate(0, 0, 1).Format(histTime)), x.Format("2006-01-02")
		}
		d.Day = day.Format("2006-01-02")
		d.PrevDay, d.PrevName = link(-1)
		if day.Before(a.History.Today()) {
			d.NextDay, d.NextName = link(1)
		}
		if len(rows) > size {
			rows = rows[:size]
			d.Older = histURL(regPath, v, "skip", strconv.Itoa(skip+size))
		}
		if skip > 0 {
			d.Newest = histURL(regPath, v)
		}
	} else {
		if ts, id, ok := strings.Cut(v.Get("before"), "."); ok {
			f.Before.TS, _ = strconv.ParseInt(ts, 10, 64)
			f.Before.ID, _ = strconv.ParseInt(id, 10, 64)
			d.Newest = histURL(regPath, v)
		}
		rows, err = a.History.Search(f, size+1)
		if len(rows) > size {
			rows = rows[:size]
			p := rows[size-1].Pos
			d.Older = histURL(regPath, v, "before", fmt.Sprintf("%d.%d", p.TS, p.ID))
		}
	}
	for _, x := range rows {
		d.Rows = append(d.Rows, a.histRow(x, names))
	}
	return err
}

// fill: the choices of the filter and of the settings.
func (d *histData) fill(v url.Values, a *App, names map[int64]string) {
	list := func(k string, vals []string, name func(string) string) (out []opt) {
		for _, x := range vals {
			out = append(out, opt{Value: x, Name: name(x), On: v.Get(k) == x})
		}
		return
	}
	nums := func(k string, vals []uint32, name func(uint32) string) (out []opt) {
		for _, x := range vals {
			s := strconv.FormatUint(uint64(x), 10)
			out = append(out, opt{Value: s, Name: name(x), On: v.Get(k) == s})
		}
		return
	}
	d.FType = nums("type", histTypes, typeName)
	d.FClass = nums("class", []uint32{1, 3, 4, 255}, className)
	d.FRCode = nums("rcode", []uint32{0, 1, 2, 3, 4, 5}, rcodeName)
	d.FProto = list("proto", histProtos, func(s string) string { return s })
	if v.Get("size") == "" {
		v.Set("size", "50")
	}
	for _, n := range histSizes {
		s := strconv.Itoa(n)
		d.FSize = append(d.FSize, opt{Value: s, Name: s, On: v.Get("size") == s})
	}
	if v.Get("size") == "50" {
		v.Del("size")
	}
	for _, k := range []string{"type", "class", "proto", "rcode", "ip", "from", "to"} {
		d.More = d.More || v.Get(k) != ""
	}
	chosen := d.Conf.Only
	if len(chosen) > 0 {
		d.Who = "only"
	} else if len(d.Conf.Skip) > 0 {
		d.Who, chosen = "skip", d.Conf.Skip
	}
	devs, _ := a.Store.Devices() // in name order
	for _, x := range devs {
		s := strconv.FormatInt(x.ID, 10)
		d.FDev = append(d.FDev, opt{Value: s, Name: names[x.ID], On: v.Get("device") == s})
		d.Devices = append(d.Devices, opt{Value: s, Name: names[x.ID], On: slices.Contains(chosen, x.ID)})
	}
	d.FDev = append(d.FDev, opt{Value: "0", On: v.Get("device") == "0"})
	d.Devices = append(d.Devices, opt{Value: "0", On: slices.Contains(chosen, 0)})
}

func sizeText(n int64) string {
	if n < 1<<20 {
		return fmt.Sprintf("%d KB", (n+1023)>>10)
	}
	return fmt.Sprintf("%.1f MB", float64(n)/(1<<20))
}

// histLive: Server-Sent Events, each one with some rows already in HTML, from
// the oldest. 204 tells the browser not to try again.
func (a *App) histLive(w http.ResponseWriter, r *http.Request) {
	f, bad := a.histFilter(r.URL.Query())
	last, rows, end, ok := a.History.Live()
	if !ok || bad != "" {
		if ok {
			end()
		}
		w.WriteHeader(http.StatusNoContent)
		return
	}
	defer end()
	h := w.Header()
	h.Set("Content-Type", "text/event-stream")
	h.Set("Cache-Control", "no-store")
	h.Set("X-Accel-Buffering", "no") // nginx would hold the rows
	rc := http.NewResponseController(w)
	tpl := a.page(r, "queryhistory")
	names, read := a.histNames(), time.Now()

	type item struct {
		Key  string `json:"key"`
		HTML string `json:"html"`
	}
	send := func(event string, list []qhist.Entry) bool {
		out := []item{}
		if time.Since(read) > 30*time.Second {
			names, read = a.histNames(), time.Now()
		}
		for _, e := range list {
			row := a.histRow(qhist.Row{Entry: e, N: 1}, names)
			var b bytes.Buffer
			if err := tpl.ExecuteTemplate(&b, "histrow", row); err != nil {
				log.Printf("web: live query log: %v", err)
				return false
			}
			out = append(out, item{row.Key, b.String()})
		}
		b, _ := json.Marshal(out)
		if _, err := fmt.Fprintf(w, "event: %s\ndata: %s\n\n", event, b); err != nil {
			return false
		}
		return rc.Flush() == nil
	}
	var wait []qhist.Entry
	for _, e := range last {
		if f.Match(&e) {
			wait = append(wait, e)
		}
	}
	if !send("start", wait) { // the page empties the table: it may be connecting again
		return
	}
	wait = nil
	tick := time.NewTicker(500 * time.Millisecond)
	defer tick.Stop()
	limit := time.After(liveLimit)
	quiet := time.Now()
	for {
		select {
		case <-r.Context().Done():
			return
		case <-limit:
			return
		case e, open := <-rows:
			if !open {
				send("off", nil)
				return
			}
			if f.Match(&e) {
				wait = append(wait, e)
			}
		case <-tick.C:
			if len(wait) == 0 && time.Since(quiet) < 15*time.Second {
				continue
			}
			if !send("rows", wait) { // also empty: a closed browser is noticed
				return
			}
			wait, quiet = nil, time.Now()
		}
	}
}

// histExport: every row of the filter, as CSV or JSON.
func (a *App) histExport(w http.ResponseWriter, r *http.Request) {
	v := r.URL.Query()
	f, bad := a.histFilter(v)
	if bad != "" {
		http.Error(w, i18n.T(reqLang(r), bad), http.StatusBadRequest)
		return
	}
	format := v.Get("format")
	if format != "csv" && format != "json" {
		http.NotFound(w, r)
		return
	}
	names, loc := a.histNames(), a.Devices.Location()
	rows, err := a.History.Search(f, 1000)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	h := w.Header()
	h.Set("Cache-Control", "no-store")
	h.Set("Content-Disposition", fmt.Sprintf(`attachment; filename="querylog-%s.%s"`, time.Now().In(loc).Format("20060102-1504"), format))
	cols := []string{"time", "device", "ip", "protocol", "result", "reason", "source", "rcode", "ms", "domain", "type", "class", "answer"}
	cw := csv.NewWriter(w)
	if format == "csv" {
		h.Set("Content-Type", "text/csv; charset=utf-8")
		cw.Write(cols)
	} else {
		h.Set("Content-Type", "application/json")
		w.Write([]byte("["))
	}
	first := true
	for len(rows) > 0 {
		for _, x := range rows {
			e := a.histRow(x, names)
			res, ip := "allowed", ""
			if e.Blocked {
				res = "blocked"
			}
			if e.IP.IsValid() {
				ip = e.IP.String()
			}
			vals := []string{e.At.In(loc).Format("2006-01-02T15:04:05.000Z07:00"), e.Client, ip, e.Proto, res, e.Why, e.From, e.RName,
				strconv.FormatInt(e.Ms, 10), e.Name, e.TypeName, e.ClassName, e.Answer}
			if format == "csv" {
				for i := range vals {
					vals[i] = noFormula(vals[i])
				}
				cw.Write(vals)
				continue
			}
			var b bytes.Buffer
			b.WriteString(map[bool]string{true: "\n{", false: ",\n{"}[first])
			first = false
			for i, c := range cols {
				if i > 0 {
					b.WriteByte(',')
				}
				s, _ := json.Marshal(vals[i])
				if c == "ms" {
					s = []byte(vals[i])
				}
				fmt.Fprintf(&b, "%q:%s", c, s)
			}
			b.WriteByte('}')
			w.Write(b.Bytes())
		}
		cw.Flush()
		if r.Context().Err() != nil || len(rows) < 1000 {
			break
		}
		f.Before = rows[len(rows)-1].Pos
		if rows, err = a.History.Search(f, 1000); err != nil {
			log.Printf("query log: export: %v", err)
			panic(http.ErrAbortHandler) // the browser must see a broken download, not a short one
		}
	}
	if format == "json" {
		w.Write([]byte("\n]\n"))
	}
}

// noFormula: anyone on the network chooses the names asked: a spreadsheet must
// not take one for a formula.
func noFormula(s string) string {
	if s != "" && strings.ContainsRune("=+-@\t\r", rune(s[0])) {
		return "'" + s
	}
	return s
}

// histConf: the saved configuration of the module.
func (a *App) histConf() qhist.Config {
	if a.Plugins != nil {
		if p, err := a.Plugins.Get(qhist.ID); err == nil {
			return qhist.ParseConfig([]byte(p.Config))
		}
	}
	return qhist.ParseConfig(nil)
}

func (a *App) histSettings(w http.ResponseWriter, r *http.Request) {
	if a.Plugins == nil {
		back(w, r, regPath, "Error: plugins not available")
		return
	}
	r.ParseForm()
	c := qhist.Config{Problems: r.FormValue("problems") == "1", SaveIP: r.FormValue("ip") == "1", Answers: r.FormValue("answers") == "1",
		Only: []int64{}, Skip: []int64{}}
	c.Days, _ = strconv.Atoi(r.FormValue("days"))
	c.MaxMB, _ = strconv.Atoi(r.FormValue("mb"))
	if !slices.Contains(qhist.Days, c.Days) {
		back(w, r, regPath, "Error: invalid duration")
		return
	}
	if c.MaxMB < histMinMB || c.MaxMB > histMaxMB {
		back(w, r, regPath, "Error: the space must be between 50 and 100,000 MB")
		return
	}
	var ids []int64
	for _, s := range r.Form["dev"] {
		if n, err := strconv.ParseInt(s, 10, 64); err == nil {
			ids = append(ids, n)
		}
	}
	if who := r.FormValue("who"); who != "all" && len(ids) == 0 {
		back(w, r, regPath, "Error: choose at least one device")
		return
	} else if who == "only" {
		c.Only = ids
	} else if who == "skip" {
		c.Skip = ids
	}
	b, _ := json.MarshalIndent(c, "", "  ")
	if err := a.Plugins.SetConfig(qhist.ID, string(b)); err != nil {
		back(w, r, regPath, "Error: "+err.Error())
		return
	}
	a.History.Configure(b) // at once, not at the next minute
	back(w, r, regPath, "Saved.")
}

// histOff turns the module off and, if asked, deletes the files.
func (a *App) histOff(w http.ResponseWriter, r *http.Request) {
	if a.Plugins == nil {
		back(w, r, regPath, "Error: plugins not available")
		return
	}
	if err := a.Plugins.Disable(qhist.ID); err != nil {
		back(w, r, regPath, "Error: "+err.Error())
		return
	}
	u, _ := userFrom(r)
	log.Printf("plugin %s turned off by %s", qhist.ID, u.Username)
	if r.FormValue("wipe") != "1" {
		back(w, r, regPath, "Log turned off. The saved requests stay until they expire.")
		return
	}
	a.histWipe(w, r)
}

func (a *App) histWipe(w http.ResponseWriter, r *http.Request) {
	if err := a.History.Wipe(); err != nil {
		back(w, r, regPath, "Error: "+err.Error())
		return
	}
	back(w, r, regPath, "Saved requests deleted.")
}

type domainData struct {
	Name     string
	Check    filter.CheckResult
	Why      string // code of the reason, empty = reached without a row
	WhyName  string
	Device   int64
	Client   string
	Profile  store.Profile // of the device; ID 0 = none
	Network  bool          // an exception of the network can unblock it
	OwnRule  bool          // the profile already allows it
	Requests string        // the requests for this domain
}

// histDomain: why a domain is blocked, and how to unblock it.
func (a *App) histDomain(w http.ResponseWriter, r *http.Request) {
	name, ok := filter.NormDomain(r.FormValue("name"))
	if !ok {
		back(w, r, regPath, "Invalid domain")
		return
	}
	d := domainData{Name: name, Check: a.Filter.Check(name), Why: r.FormValue("why")}
	d.WhyName = whyNames[d.Why]
	d.Requests = histURL(regPath, url.Values{"q": {name}, "saved": {r.FormValue("saved")}})
	d.Device, _ = strconv.ParseInt(r.FormValue("device"), 10, 64)
	devs, _ := a.Store.Devices()
	for _, x := range devs {
		if x.ID == d.Device && x.ID != 0 {
			d.Client = x.Name
			d.Profile, _ = a.Store.Profile(x.Profile)
		}
	}
	d.OwnRule = slices.Contains(d.Profile.Rules.Allow, name)
	// the profile decides before the network, and the rebinding protection has
	// its own exceptions (Settings)
	d.Network = d.Why != "profile" && d.Why != "rebind" && d.Check.AllowBy == ""
	w.Header().Set("Cache-Control", "no-store")
	a.renderTpl(w, r, "resolution", "querydomain", "Log", d)
}

// histAllow adds an exception for the whole network or for a profile.
func (a *App) histAllow(w http.ResponseWriter, r *http.Request) {
	name, ok := filter.NormDomain(r.FormValue("name"))
	path := regPath + "/domain?name=" + url.QueryEscape(name)
	if !ok {
		back(w, r, regPath, "Invalid domain")
		return
	}
	if r.FormValue("profile") == "" {
		if err := a.Store.AddCustom(name, "allow"); err != nil {
			back(w, r, path, "Error: "+err.Error())
			return
		}
		a.Filter.RebuildAsync()
		back(w, r, path, "Unblocked for the whole network: it takes effect in a few seconds.")
		return
	}
	id, _ := strconv.ParseInt(r.FormValue("profile"), 10, 64)
	p, ok := a.Store.Profile(id)
	if !ok {
		back(w, r, path, "Error: the profile does not exist")
		return
	}
	if !slices.Contains(p.Rules.Allow, name) {
		p.Rules.Allow = append(p.Rules.Allow, name)
		if _, err := a.Store.SaveProfile(p); err != nil {
			back(w, r, path, "Error: "+err.Error())
			return
		}
	}
	if err := a.Devices.Apply(); err != nil {
		back(w, r, path, "Error: "+err.Error())
		return
	}
	back(w, r, path, "Saved (active within 15 seconds).")
}
