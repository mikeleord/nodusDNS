package web

// Resolution › Query log: the single queries, only in memory and only for the
// chosen time (internal/querylog). Only administrators see it.

import (
	"fmt"
	"log"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"nodusdns/internal/i18n"
	"nodusdns/internal/querylog"
	"nodusdns/internal/stats"
)

const (
	regPath = "/resolution/query-log"
	regRows = 500 // rows shown; with the filter all of them are searched
)

type regRow struct {
	querylog.Entry
	Client   string
	Known    bool
	TypeName string
	When     string
}

type regData struct {
	State   querylog.State
	Left    int // minutes to the end
	Wipe    int // minutes to the deletion
	Minutes []int
	Rows    []regRow
	Q       string
	Only    bool // only the blocked ones
	Max     int
	Limit   int
	Saved   int  // days saved by the «Query log» module, now off
	HistOn  bool // the module is on
}

func (a *App) regPage(w http.ResponseWriter, r *http.Request) {
	hist := a.History.Status()
	if r.FormValue("temporary") != "1" && (hist.On || r.FormValue("saved") == "1" && hist.Days > 0) {
		a.histPage(w, r)
		return
	}
	d := regData{State: a.QueryLog.State(), Minutes: querylog.Minutes, Max: querylog.Max, Limit: regRows, Saved: hist.Days, HistOn: hist.On,
		Q: strings.ToLower(strings.TrimSpace(r.FormValue("q"))), Only: r.FormValue("blocked") == "1"}
	d.Left, d.Wipe = minutesLeft(d.State.Until), minutesLeft(d.State.Wipe)
	names := map[int64]string{}
	devs, _ := a.Store.Devices()
	for _, x := range devs {
		names[x.ID] = x.Name
	}
	client := func(e querylog.Entry) string {
		if n := names[e.Device]; n != "" {
			return n
		}
		return e.From.String()
	}
	list := a.QueryLog.List(regRows, func(e querylog.Entry) bool {
		return (!d.Only || e.Blocked) && (d.Q == "" || strings.Contains(e.Name, d.Q) ||
			strings.Contains(strings.ToLower(client(e)), d.Q) || strings.Contains(e.From.String(), d.Q))
	})
	loc := a.Devices.Location()
	for _, e := range list {
		typ := stats.TypeName(e.Type)
		if typ == "other" {
			typ = fmt.Sprintf("TYPE%d", e.Type)
		}
		d.Rows = append(d.Rows, regRow{Entry: e, Client: client(e), Known: names[e.Device] != "", TypeName: typ, When: e.At.In(loc).Format("15:04:05")})
	}
	w.Header().Set("Cache-Control", "no-store")
	a.renderTpl(w, r, "resolution", "querylog", "Log", d)
}

func (a *App) regStart(w http.ResponseWriter, r *http.Request) {
	n, err := strconv.Atoi(r.FormValue("min"))
	if err != nil || !slices.Contains(querylog.Minutes, n) {
		back(w, r, regPath, "Error: invalid duration")
		return
	}
	a.QueryLog.Start(time.Duration(n) * time.Minute)
	u, _ := userFrom(r)
	log.Printf("query log turned on for %d minutes by %s", n, u.Username)
	back(w, r, regPath, i18n.N("Log on: it turns off by itself."))
}

func (a *App) regStop(w http.ResponseWriter, r *http.Request) {
	if r.FormValue("keep") == "1" {
		a.QueryLog.Stop()
		back(w, r, regPath, "Log turned off. The rows are deleted automatically in one hour.")
		return
	}
	a.QueryLog.Clear()
	back(w, r, regPath, "Log turned off and deleted.")
}
