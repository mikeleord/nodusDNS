//go:build wasip1

// Example community plugin, as simple as possible: on the days between
// "from" and "to" (month-day) it shows a message on the login page and on the
// dashboard (banner permission). Outside those days it shows nothing.
//
// The real Christmas greetings are an official module, inside nodusDNS
// (internal/modules/christmas): this is the same code as a WASM plugin, to
// copy to write your own.
//
// Build (from the project folder):
//
//	bash plugins/build.sh example-banner   ->  plugins/example-banner.zip
//
// Configuration (Settings › Plugins):
//
//	{"message": "Hello from a WASM plugin!", "from": "01-01", "to": "12-31"}
//
// "from" > "to" means the period goes past New Year
// (e.g. "12-20" … "01-06").
package main

import (
	"encoding/json"
	"unsafe"
)

func main() {}

type input struct {
	Date   string `json:"date"` // YYYY-MM-DD
	Config struct {
		Message string `json:"message"`
		From    string `json:"from"` // MM-DD
		To      string `json:"to"`
	} `json:"config"`
}

type output struct {
	Banner string `json:"banner,omitempty"`
	Log    string `json:"log,omitempty"`
}

// inPeriod: md (MM-DD) is between from and to inclusive; from > to goes past New Year.
func inPeriod(md, from, to string) bool {
	if from == "" || to == "" {
		return true // no period = always
	}
	if from <= to {
		return md >= from && md <= to
	}
	return md >= from || md <= to
}

func decide(in input) output {
	c := in.Config
	if c.Message == "" || len(in.Date) != 10 {
		return output{}
	}
	if !inPeriod(in.Date[5:], c.From, c.To) {
		return output{}
	}
	return output{Banner: c.Message}
}

// ---- interface with nodusDNS (the same for all Go plugins) ----

var keep [][]byte // the memory given to the host stays alive until the next call

//go:wasmexport nd_alloc
func ndAlloc(n int32) int32 {
	b := make([]byte, n)
	keep = append(keep[:0], b)
	return int32(uintptr(unsafe.Pointer(unsafe.SliceData(b))))
}

//go:wasmexport nd_tick
func ndTick(ptr, n int32) int64 {
	in := unsafe.Slice((*byte)(unsafe.Pointer(uintptr(ptr))), n)
	var x input
	var out output
	if err := json.Unmarshal(in, &x); err != nil {
		out.Log = "invalid config: " + err.Error()
	} else {
		out = decide(x)
	}
	b, _ := json.Marshal(out)
	keep = append(keep, b)
	return int64(uintptr(unsafe.Pointer(unsafe.SliceData(b))))<<32 | int64(len(b))
}
