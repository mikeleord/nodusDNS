// Package deploy: nodusDNS system files (systemd units, rules for
// dnsdist, reload scripts) inside the binary, so install.sh takes them
// from the binary itself: nodusdns -export-files <folder>. The optional files for
// CrowdSec are in the crowdsec subfolder.
package deploy

import (
	"embed"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

//go:embed dnsdist-nodusdns.lua nodusdns.service nodusdns-recursor.path nodusdns-recursor.service nodusdns-tls.path nodusdns-tls.service nodusdns-listen.path nodusdns-listen.service nodusdns-forwarder.path nodusdns-forwarder.service recursor-reload.sh tls-reload.sh listen-apply.sh crowdsec
var files embed.FS

// Export writes the files in dir (scripts executable).
func Export(dir string) ([]string, error) {
	var out []string
	err := fs.WalkDir(files, ".", func(name string, e fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		to := filepath.Join(dir, filepath.FromSlash(name))
		if e.IsDir() {
			return os.MkdirAll(to, 0o755)
		}
		b, err := files.ReadFile(name)
		if err != nil {
			return err
		}
		mode := os.FileMode(0o644)
		if strings.HasSuffix(name, ".sh") {
			mode = 0o755
		}
		out = append(out, name)
		return os.WriteFile(to, b, mode)
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}
