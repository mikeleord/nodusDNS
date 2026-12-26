package web

// Settings › Backup: download, restore, automatic copies.
// Dashboard: totals of the last 30 days.

import (
	"fmt"
	"io"
	"log"
	"net/http"
	"nodusdns/internal/i18n"
	"time"

	"nodusdns/internal/backup"
	"nodusdns/internal/devices"
	"nodusdns/internal/health"
	"nodusdns/internal/stats"
)

const backupPath = "/settings/backup"

type backupData struct {
	Files []backup.File
}

func (a *App) backupPage(w http.ResponseWriter, r *http.Request) {
	a.renderTpl(w, r, "settings", "backup", "Backup", backupData{Files: a.Backup.List()})
}

func (a *App) backupDownload(w http.ResponseWriter, r *http.Request) {
	secrets := r.FormValue("secrets") == "1"
	name := "nodusdns-" + time.Now().Format("20060102-1504") + ".tar.gz"
	w.Header().Set("Content-Type", "application/gzip")
	w.Header().Set("Content-Disposition", `attachment; filename="`+name+`"`)
	if err := a.Backup.Write(w, secrets, ""); err != nil {
		log.Printf("backup: %v", err)
	}
}

func (a *App) backupNow(w http.ResponseWriter, r *http.Request) {
	if _, err := a.Backup.Auto(i18n.N("manual")); err != nil {
		back(w, r, backupPath, "Error: "+err.Error())
		return
	}
	back(w, r, backupPath, "Copy saved on the server.")
}

func (a *App) backupGet(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	f, err := a.Backup.Open(name)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	defer f.Close()
	w.Header().Set("Content-Type", "application/gzip")
	w.Header().Set("Content-Disposition", `attachment; filename="`+name+`"`)
	io.Copy(w, f)
}

// maxBackupFile is the largest backup file accepted (a variable for the tests).
var maxBackupFile int64 = 300 << 20

// backupRestore: from an uploaded file or from an automatic copy (field name).
func (a *App) backupRestore(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, maxBackupFile) // before FormValue, which reads the whole form
	var src io.Reader
	if name := r.FormValue("name"); name != "" {
		f, err := a.Backup.Open(name)
		if err != nil {
			back(w, r, backupPath, "Error: copy not found")
			return
		}
		defer f.Close()
		src = f
	} else {
		f, _, err := r.FormFile("file")
		if err != nil {
			back(w, r, backupPath, "Error: choose the backup file (300 MB at most)")
			return
		}
		defer f.Close()
		src = f
	}
	man, err := a.Backup.Stage(src)
	if err != nil {
		back(w, r, backupPath, "Error: "+err.Error())
		return
	}
	what := i18n.N("settings")
	if man.Secrets {
		what = i18n.N("settings, accounts and certificates")
	}
	msg := fmt.Sprintf("Restoring the %s copy (%s): the server is restarting, reload the page in a few seconds.",
		man.Created.Local().Format("02/01/2006 15:04"), what)
	back(w, r, backupPath, msg)
	if a.Restart != nil {
		go func() {
			time.Sleep(500 * time.Millisecond)
			a.Restart()
		}()
	}
}

// ---- dashboard: last 30 days ----

type dayBar struct {
	Day            time.Time
	Total, Blocked uint64
}

type statsData struct {
	stats.Snapshot
	Days       []dayBar
	DaysMax    uint64
	DaysTotal  uint64
	DaysBlock  uint64
	Health     []health.Check
	HealthAt   time.Time
	Clients    int // distinct clients in the last 24 hours
	Unknown    int // of these, how many are not in Devices
	UnknownMax int // alert threshold, 0 = off
	TopOn      bool
	TopClients []devices.TopClient
	HealthOn   bool // active checks (even if the first round is not over yet)
}

func (a *App) dailyBars(n int) ([]dayBar, uint64) {
	rows, err := a.Store.Daily(n)
	if err != nil {
		log.Printf("daily statistics: %v", err)
	}
	by := map[string]dayBar{}
	for _, d := range rows {
		by[d.Day] = dayBar{Total: uint64(d.Queries), Blocked: uint64(d.Blocked)}
	}
	today := time.Now()
	var out []dayBar
	var max uint64
	for i := n - 1; i >= 0; i-- {
		t := time.Date(today.Year(), today.Month(), today.Day()-i, 0, 0, 0, 0, time.Local)
		b := by[t.Format("2006-01-02")]
		b.Day = t
		if b.Total > max {
			max = b.Total
		}
		out = append(out, b)
	}
	return out, max
}
