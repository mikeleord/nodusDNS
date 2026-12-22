// Package homeassistant holds the Home Assistant integration
// (custom_components/nodusdns, in Python) and packs it into a zip that the
// panel offers for download. The same folder, with hacs.json and README.md,
// is ready for a separate HACS repository (see README.md).
package homeassistant

import (
	"archive/zip"
	"bytes"
	"embed"
	"encoding/json"
	"io/fs"
	"path"
	"strings"
	"sync"
	"time"
)

//go:embed all:custom_components
var files embed.FS

const dir = "custom_components/nodusdns"

// Version: the integration version, from manifest.json.
func Version() string {
	b, err := fs.ReadFile(files, dir+"/manifest.json")
	if err != nil {
		return ""
	}
	var m struct {
		Version string `json:"version"`
	}
	if json.Unmarshal(b, &m) != nil {
		return ""
	}
	return m.Version
}

// FileName: name of the zip to download.
func FileName() string {
	return "nodusdns-homeassistant-" + Version() + ".zip"
}

// Zip: custom_components/nodusdns/... ready to copy into the config folder
// of Home Assistant. Built only once, always identical byte for byte.
var Zip = sync.OnceValues(build)

// fixed dates: the zip does not change from one build to the next
var stamp = time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)

func skip(p string) bool {
	return strings.Contains(p, "__pycache__") || strings.HasSuffix(p, ".pyc")
}

func build() ([]byte, error) {
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	err := fs.WalkDir(files, dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || skip(p) {
			return err
		}
		b, err := fs.ReadFile(files, p)
		if err != nil {
			return err
		}
		w, err := zw.CreateHeader(&zip.FileHeader{Name: path.Clean(p), Method: zip.Deflate, Modified: stamp})
		if err != nil {
			return err
		}
		_, err = w.Write(b)
		return err
	})
	if err == nil {
		err = zw.Close()
	}
	return buf.Bytes(), err
}
