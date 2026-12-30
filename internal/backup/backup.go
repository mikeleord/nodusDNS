// Package backup: backup of the settings (database) and, if
// requested, of accounts and certificates; daily automatic copies;
// restore at the app restart.
//
// The file is a .tar.gz with manifest.json, nodusdns.db, notify.json (if present)
// and optionally acme/*, dnscrypt/*, tls/* and keys/*. The downloaded lists are not needed: they download again by themselves.
package backup

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"nodusdns/internal/store"
)

const (
	dbName     = "nodusdns.db"
	notifyName = "notify.json" // channels and choices of Settings › Alerts
	format     = 1
	maxFile    = 256 << 20 // 256 MiB per file
	maxEntries = 1000      // files in a backup: a normal one has a few tens
	keepAuto   = 7
	autoPrefix = "nodusdns-"
)

// maxTotal: everything a backup may hold once unpacked, so that a small file
// cannot fill the disk (a variable for the tests).
var maxTotal int64 = maxFile + 64<<20

// Manifest describes the content of the backup.
type Manifest struct {
	App     string    `json:"app"`
	Format  int       `json:"format"`
	Created time.Time `json:"created"`
	Host    string    `json:"host"`
	Secrets bool      `json:"secrets"` // holds accounts and certificates
	Note    string    `json:"note,omitempty"`
}

type Manager struct {
	Store   *store.Store
	DataDir string
}

func (m *Manager) dir() string { return filepath.Join(m.DataDir, "backups") }

// Write writes the backup to w.
func (m *Manager) Write(w io.Writer, secrets bool, note string) error {
	tmp, err := os.MkdirTemp(m.DataDir, ".backup-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	snap := filepath.Join(tmp, dbName)
	if err := m.Store.Snapshot(snap); err != nil {
		return fmt.Errorf("database copy: %w", err)
	}
	host, _ := os.Hostname()
	man, _ := json.MarshalIndent(Manifest{App: "nodusDNS", Format: format, Created: time.Now(), Host: host, Secrets: secrets, Note: note}, "", " ")

	gz := gzip.NewWriter(w)
	tw := tar.NewWriter(gz)
	add := func(name string, b []byte, mode int64) error {
		if err := tw.WriteHeader(&tar.Header{Name: name, Mode: mode, Size: int64(len(b)), ModTime: time.Now(), Typeflag: tar.TypeReg}); err != nil {
			return err
		}
		_, err := tw.Write(b)
		return err
	}
	if err := add("manifest.json", man, 0o644); err != nil {
		return err
	}
	db, err := os.ReadFile(snap)
	if err != nil {
		return err
	}
	if err := add(dbName, db, 0o600); err != nil {
		return err
	}
	// notify.json in every backup: its secret fields are encrypted and the
	// key goes only into backups with secrets, as for the database
	if b, err := os.ReadFile(filepath.Join(m.DataDir, notifyName)); err == nil {
		if err := add(notifyName, b, 0o600); err != nil {
			return err
		}
	} else if !os.IsNotExist(err) {
		return err
	}
	if secrets {
		for _, sub := range secretDirs {
			ents, _ := os.ReadDir(filepath.Join(m.DataDir, sub))
			for _, e := range ents {
				if !e.Type().IsRegular() || strings.HasSuffix(e.Name(), ".tmp") || strings.HasSuffix(e.Name(), "-journal") {
					continue
				}
				b, err := os.ReadFile(filepath.Join(m.DataDir, sub, e.Name()))
				if err != nil {
					return err
				}
				if err := add(sub+"/"+e.Name(), b, 0o600); err != nil {
					return err
				}
			}
		}
	}
	if err := tw.Close(); err != nil {
		return err
	}
	return gz.Close()
}

// Stage checks the backup and prepares it in <data_dir>/restore: it will be
// applied by ApplyStaged at the next start. First it makes an automatic copy
// of the current state.
func (m *Manager) Stage(r io.Reader) (Manifest, error) {
	var man Manifest
	tmp, err := os.MkdirTemp(m.DataDir, ".restore-")
	if err != nil {
		return man, err
	}
	defer os.RemoveAll(tmp)
	gz, err := gzip.NewReader(r)
	if err != nil {
		return man, errors.New("not a nodusDNS backup (.tar.gz)")
	}
	tr := tar.NewReader(gz)
	seen := map[string]bool{}
	total, entries := int64(0), 0
	for {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return man, fmt.Errorf("damaged archive: %w", err)
		}
		if h.Typeflag != tar.TypeReg {
			continue
		}
		name, ok := allowed(h.Name)
		if !ok {
			continue // unknown files: ignored
		}
		if h.Size > maxFile {
			return man, fmt.Errorf("%s too large", name)
		}
		total += h.Size
		if entries++; total > maxTotal || entries > maxEntries {
			return man, errors.New("the backup is too large once unpacked")
		}
		dst := filepath.Join(tmp, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(dst), 0o700); err != nil {
			return man, err
		}
		f, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
		if err != nil {
			return man, err
		}
		_, err = io.Copy(f, io.LimitReader(tr, maxFile))
		f.Close()
		if err != nil {
			return man, err
		}
		seen[name] = true
	}
	if !seen["manifest.json"] || !seen[dbName] {
		return man, errors.New("not a nodusDNS backup: manifest.json or the database is missing")
	}
	b, _ := os.ReadFile(filepath.Join(tmp, "manifest.json"))
	if json.Unmarshal(b, &man) != nil || man.App != "nodusDNS" {
		return man, errors.New("not a nodusDNS backup")
	}
	if man.Format > format {
		return man, errors.New("backup made with a newer version of nodusDNS: update the app first")
	}
	if err := store.CheckFile(filepath.Join(tmp, dbName)); err != nil {
		return man, err
	}
	// copy of the current state, to be able to go back
	if _, err := m.Auto("before restore"); err != nil {
		return man, fmt.Errorf("copy of the current state: %w", err)
	}
	dst := filepath.Join(m.DataDir, "restore")
	os.RemoveAll(dst)
	if err := os.Rename(tmp, dst); err != nil {
		return man, err
	}
	return man, nil
}

// secretDirs: folders with secrets, in the backup only if requested.
var secretDirs = []string{"acme", "dnscrypt", "tls", KeysDir}

// KeysDir: the folder of the key for the credentials encrypted in the database.
// A backup without secrets has the encrypted credentials but not the key.
const KeysDir = "keys"

func secretDir(dir string) bool {
	for _, d := range secretDirs {
		if dir == d+"/" {
			return true
		}
	}
	return false
}

// allowed: only the expected files, without odd paths.
func allowed(name string) (string, bool) {
	name = path.Clean(strings.TrimPrefix(name, "./"))
	if name == "manifest.json" || name == dbName || name == notifyName {
		return name, true
	}
	dir, base := path.Split(name)
	if secretDir(dir) && base != "" && base != "." && base != ".." && !strings.HasPrefix(base, ".") {
		return name, true
	}
	return "", false
}

// ApplyStaged must be called at start, before opening the database.
func ApplyStaged(dataDir string) (bool, error) {
	src := filepath.Join(dataDir, "restore")
	if _, err := os.Stat(filepath.Join(src, dbName)); err != nil {
		return false, nil
	}
	db := filepath.Join(dataDir, dbName)
	for _, sfx := range []string{"-wal", "-shm"} {
		// the WAL of the old database must not be applied to the new one
		if err := os.Remove(db + sfx); err != nil && !os.IsNotExist(err) {
			return false, err
		}
	}
	if err := os.Rename(filepath.Join(src, dbName), db); err != nil {
		return false, err
	}
	// a backup from an earlier version has no notify.json: the current one stays
	if _, err := os.Stat(filepath.Join(src, notifyName)); err == nil {
		if err := os.Rename(filepath.Join(src, notifyName), filepath.Join(dataDir, notifyName)); err != nil {
			return true, err
		}
	}
	for _, sub := range secretDirs {
		if _, err := os.Stat(filepath.Join(src, sub)); err != nil {
			continue // backup without secrets: the current ones stay
		}
		old := filepath.Join(dataDir, sub)
		os.RemoveAll(old + ".old")
		os.Rename(old, old+".old")
		if err := os.Rename(filepath.Join(src, sub), old); err != nil {
			os.Rename(old+".old", old)
			return true, err
		}
		os.Chmod(old, 0o700)
		os.RemoveAll(old + ".old")
		if sub == "tls" {
			// makes systemd reinstall the certificate
			os.WriteFile(filepath.Join(old, "reload"), []byte(time.Now().Format(time.RFC3339)+"\n"), 0o600)
		}
	}
	return true, os.RemoveAll(src)
}

// File is an automatic copy saved on the server.
type File struct {
	Name    string
	Size    int64
	ModTime time.Time
	Note    string
}

// Auto saves a full copy in <data_dir>/backups and keeps the last 7.
func (m *Manager) Auto(note string) (string, error) {
	if err := os.MkdirAll(m.dir(), 0o700); err != nil {
		return "", err
	}
	name := autoPrefix + time.Now().Format("20060102-150405") + ".tar.gz"
	if note != "" {
		name = autoPrefix + time.Now().Format("20060102-150405") + "-" + strings.ReplaceAll(note, " ", "-") + ".tar.gz"
	}
	p := filepath.Join(m.dir(), name)
	f, err := os.OpenFile(p+".tmp", os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return "", err
	}
	err = m.Write(f, true, note)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		os.Remove(p + ".tmp")
		return "", err
	}
	if err := os.Rename(p+".tmp", p); err != nil {
		return "", err
	}
	m.prune()
	return name, nil
}

// BeforeUpdate saves a full copy of the data as they are, before a new version
// opens them. It works with the service running too. It returns the path.
func BeforeUpdate(dataDir string) (string, error) {
	db, err := store.OpenAsIs(filepath.Join(dataDir, dbName))
	if err != nil {
		return "", err
	}
	defer db.Close()
	m := &Manager{Store: db, DataDir: dataDir}
	name, err := m.Auto("before update")
	if err != nil {
		return "", err
	}
	return filepath.Join(m.dir(), name), nil
}

func (m *Manager) prune() {
	files := m.List()
	for i := keepAuto; i < len(files); i++ {
		os.Remove(filepath.Join(m.dir(), files[i].Name))
	}
}

// List: automatic copies, most recent first.
func (m *Manager) List() []File {
	ents, _ := os.ReadDir(m.dir())
	var out []File
	for _, e := range ents {
		n := e.Name()
		if !strings.HasPrefix(n, autoPrefix) || !strings.HasSuffix(n, ".tar.gz") {
			continue
		}
		info, err := e.Info()
		if err != nil {
			continue
		}
		f := File{Name: n, Size: info.Size(), ModTime: info.ModTime()}
		rest := strings.TrimSuffix(strings.TrimPrefix(n, autoPrefix), ".tar.gz")
		if len(rest) > 16 {
			f.Note = strings.ReplaceAll(rest[16:], "-", " ")
		}
		out = append(out, f)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name > out[j].Name })
	return out
}

// Open opens an automatic copy (only names from the list).
func (m *Manager) Open(name string) (*os.File, error) {
	for _, f := range m.List() {
		if f.Name == name {
			return os.Open(filepath.Join(m.dir(), name))
		}
	}
	return nil, os.ErrNotExist
}

// Run makes one copy a day (the first a few minutes after start, if
// the last one is older than 24 hours).
func (m *Manager) Run(ctx context.Context) {
	t := time.NewTimer(3 * time.Minute)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		next := 24 * time.Hour
		files := m.List()
		if len(files) == 0 || time.Since(files[0].ModTime) > 23*time.Hour {
			if _, err := m.Auto(""); err != nil {
				log.Printf("automatic backup: %v", err)
				next = time.Hour
			}
		} else {
			next = 24*time.Hour - time.Since(files[0].ModTime)
		}
		t.Reset(next)
	}
}
