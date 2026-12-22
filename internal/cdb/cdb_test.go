package cdb

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

func TestWriteLookup(t *testing.T) {
	p := filepath.Join(t.TempDir(), "x.cdb")
	var keys []string
	for i := 0; i < 5000; i++ {
		keys = append(keys, fmt.Sprintf("d%d.example", i))
	}
	if err := WriteFile(p, keys, []byte("1")); err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{"d0.example", "d4999.example", "d77.example"} {
		if ok, err := Lookup(p, k); !ok || err != nil {
			t.Fatalf("%s not found (%v)", k, err)
		}
	}
	if ok, _ := Lookup(p, "nope.example"); ok {
		t.Fatal("non-existent key found")
	}
}

func TestEmpty(t *testing.T) {
	p := filepath.Join(t.TempDir(), "e.cdb")
	if err := WriteFile(p, nil, []byte("1")); err != nil {
		t.Fatal(err)
	}
	if ok, _ := Lookup(p, "a"); ok {
		t.Fatal("empty cdb")
	}
}

// With the size given to CreateSize (right, too small or too large)
// the file must come out identical byte for byte to the one without size.
func TestCreateSizeSameBytes(t *testing.T) {
	dir := t.TempDir()
	var keys []string
	for i := 0; i < 20000; i++ {
		keys = append(keys, fmt.Sprintf("d%d.example", i))
	}
	write := func(name string, n int) []byte {
		p := filepath.Join(dir, name)
		w, err := CreateSize(p, n)
		if err != nil {
			t.Fatal(err)
		}
		for _, k := range keys {
			if err := w.Add(k, []byte("1")); err != nil {
				t.Fatal(err)
			}
		}
		if err := w.Commit(); err != nil {
			t.Fatal(err)
		}
		b, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	want := write("nosize.cdb", 0)
	for _, n := range []int{len(keys), 10, 1_000_000} {
		if got := write(fmt.Sprintf("n%d.cdb", n), n); !bytes.Equal(got, want) {
			t.Errorf("CreateSize(%d): file different from the one without size", n)
		}
	}
	if ok, _ := Lookup(filepath.Join(dir, "n10.cdb"), "d19999.example"); !ok {
		t.Error("key not found with a size too small")
	}
}
