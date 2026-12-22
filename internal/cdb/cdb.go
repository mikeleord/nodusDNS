// Package cdb writes CDB files (constant database by D. J. Bernstein),
// the format dnsdist reads with newCDBKVStore.
package cdb

import (
	"bufio"
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
)

type rec struct{ hash, pos uint32 }

func hash(s string) uint32 {
	h := uint32(5381)
	for i := 0; i < len(s); i++ {
		h = ((h << 5) + h) ^ uint32(s[i])
	}
	return h
}

// WriteFile writes atomically (temporary file + rename) a CDB
// with the given keys and the same value for all.
func WriteFile(path string, keys []string, value []byte) error {
	return write(path, keys, func(int) []byte { return value })
}

// WriteFileValues: like WriteFile, with a value for each key.
func WriteFileValues(path string, keys []string, values [][]byte) error {
	if len(keys) != len(values) {
		return errors.New("cdb: different number of keys and values")
	}
	return write(path, keys, func(i int) []byte { return values[i] })
}

func write(path string, keys []string, valueOf func(int) []byte) error {
	w, err := CreateSize(path, len(keys))
	if err != nil {
		return err
	}
	defer w.Abort()
	for i, k := range keys {
		if err := w.Add(k, valueOf(i)); err != nil {
			return err
		}
	}
	return w.Commit()
}

// Writer writes a CDB one key at a time, without keeping them in memory:
// only 8 bytes per key (hash and position) remain until Commit.
type Writer struct {
	path   string
	tmp    *os.File
	w      *bufio.Writer
	pos    uint64
	tables [256][]rec
	n      int
}

// Create opens the temporary file; the CDB appears in path only with Commit.
func Create(path string) (*Writer, error) { return CreateSize(path, 0) }

// CreateSize: like Create, for about n keys. The tables start with the
// right size instead of growing by doubling (less wasted memory).
func CreateSize(path string, n int) (*Writer, error) {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".cdb-*")
	if err != nil {
		return nil, err
	}
	w := &Writer{path: path, tmp: tmp, w: bufio.NewWriterSize(tmp, 1<<18), pos: 2048}
	// room for the header: 256 pairs (position, length)
	if _, err := w.w.Write(make([]byte, 2048)); err != nil {
		w.Abort()
		return nil, err
	}
	if n > 0 {
		// the keys split almost evenly among the 256 tables: a bit of
		// margin, and if a table is not enough it grows by itself
		per := n/256 + n/2048 + 16
		for i := range w.tables {
			w.tables[i] = make([]rec, 0, per)
		}
	}
	return w, nil
}

// Len: keys written so far.
func (w *Writer) Len() int { return w.n }

// Add adds a key (the caller avoids duplicates).
func (w *Writer) Add(key string, value []byte) error {
	var b8 [8]byte
	binary.LittleEndian.PutUint32(b8[0:], uint32(len(key)))
	binary.LittleEndian.PutUint32(b8[4:], uint32(len(value)))
	w.w.Write(b8[:])
	w.w.WriteString(key) // without copying the key into a new []byte
	if _, err := w.w.Write(value); err != nil {
		return err
	}
	h := hash(key)
	w.tables[h&255] = append(w.tables[h&255], rec{h, uint32(w.pos)})
	w.pos += 8 + uint64(len(key)) + uint64(len(value))
	if w.pos > 0xFFFFFFFF {
		return errTooBig
	}
	w.n++
	return nil
}

var errTooBig = errors.New("cdb: file over 4 GB")

// Abort throws away the temporary file; after Commit it does nothing.
func (w *Writer) Abort() {
	if w.tmp != nil {
		w.tmp.Close()
		os.Remove(w.tmp.Name())
		w.tmp = nil
	}
}

// Commit writes the tables and puts the file in place (atomic rename).
func (w *Writer) Commit() error {
	defer w.Abort()
	var header [2048]byte
	var b8 [8]byte
	pos := w.pos
	// a single buffer for the slots, sized for the largest table,
	// reused for all 256 tables
	most := 0
	for _, t := range w.tables {
		most = max(most, len(t))
	}
	buf := make([]rec, most*2)
	for i := range w.tables {
		t := w.tables[i]
		n := uint32(len(t) * 2)
		binary.LittleEndian.PutUint32(header[i*8:], uint32(pos))
		binary.LittleEndian.PutUint32(header[i*8+4:], n)
		slots := buf[:n]
		clear(slots)
		for _, r := range t {
			j := (r.hash >> 8) % n
			for slots[j].pos != 0 {
				j = (j + 1) % n
			}
			slots[j] = r
		}
		for _, s := range slots {
			binary.LittleEndian.PutUint32(b8[0:], s.hash)
			binary.LittleEndian.PutUint32(b8[4:], s.pos)
			w.w.Write(b8[:])
		}
		pos += uint64(n) * 8
		if pos > 0xFFFFFFFF {
			return errTooBig
		}
		w.tables[i] = nil // the written table is no longer needed
	}
	if err := w.w.Flush(); err != nil {
		return err
	}
	if _, err := w.tmp.WriteAt(header[:], 0); err != nil {
		return err
	}
	if err := w.tmp.Chmod(0o644); err != nil {
		return err
	}
	if err := w.tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(w.tmp.Name(), w.path); err != nil {
		return err
	}
	w.tmp = nil
	return nil
}

// Lookup tells whether a key exists (used in tests).
func Lookup(path, key string) (bool, error) {
	_, ok, err := Get(path, key)
	return ok, err
}

// Get reads the value of a key (used in tests).
func Get(path, key string) ([]byte, bool, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, false, err
	}
	h := hash(key)
	tpos := binary.LittleEndian.Uint32(data[(h&255)*8:])
	tlen := binary.LittleEndian.Uint32(data[(h&255)*8+4:])
	if tlen == 0 {
		return nil, false, nil
	}
	j := (h >> 8) % tlen
	for i := uint32(0); i < tlen; i++ {
		off := tpos + ((j+i)%tlen)*8
		sh := binary.LittleEndian.Uint32(data[off:])
		sp := binary.LittleEndian.Uint32(data[off+4:])
		if sp == 0 {
			return nil, false, nil
		}
		if sh != h {
			continue
		}
		kl := binary.LittleEndian.Uint32(data[sp:])
		dl := binary.LittleEndian.Uint32(data[sp+4:])
		if string(data[sp+8:sp+8+kl]) == key {
			return data[sp+8+kl : sp+8+kl+dl], true, nil
		}
	}
	return nil, false, nil
}
