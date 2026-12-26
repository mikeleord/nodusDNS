package homeassistant

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"io"
	"strings"
	"testing"
)

func TestZip(t *testing.T) {
	b, err := Zip()
	if err != nil {
		t.Fatal(err)
	}
	b2, _ := build()
	if !bytes.Equal(b, b2) {
		t.Error("the zip must always be the same")
	}
	zr, err := zip.NewReader(bytes.NewReader(b), int64(len(b)))
	if err != nil {
		t.Fatal(err)
	}
	have := map[string][]byte{}
	for _, f := range zr.File {
		if !strings.HasPrefix(f.Name, "custom_components/nodusdns/") || strings.Contains(f.Name, "__pycache__") {
			t.Errorf("misplaced file: %s", f.Name)
		}
		rc, _ := f.Open()
		have[f.Name], _ = io.ReadAll(rc)
		rc.Close()
	}
	for _, n := range []string{"__init__.py", "manifest.json", "config_flow.py", "brand/icon.png", "translations/it.json", "translations/en.json", "translations/ro.json"} {
		if have["custom_components/nodusdns/"+n] == nil {
			t.Errorf("missing %s", n)
		}
	}
	for n, c := range have {
		if strings.HasSuffix(n, ".json") && !json.Valid(c) {
			t.Errorf("%s: invalid JSON", n)
		}
	}
	if v := Version(); v == "" || FileName() != "nodusdns-homeassistant-"+v+".zip" {
		t.Errorf("version %q, name %q", v, FileName())
	}
}
