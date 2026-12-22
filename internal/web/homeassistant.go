package web

import (
	"net/http"
	"strconv"

	"nodusdns/integrations/homeassistant"
)

const haZipPath = secPath + "/homeassistant.zip"

// haDownload: the Home Assistant integration, to copy into the config
// folder. It holds no data of this server: the token is pasted afterwards.
func (a *App) haDownload(w http.ResponseWriter, r *http.Request) {
	b, err := homeassistant.Zip()
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/zip")
	w.Header().Set("Content-Disposition", `attachment; filename="`+homeassistant.FileName()+`"`)
	w.Header().Set("Content-Length", strconv.Itoa(len(b)))
	w.Write(b)
}
