//go:build wasip1

// Example plugin «Daily summary»: at the chosen time it sends an alert
// with the totals and the most blocked domains. It shows the counters and
// statistics hooks and their permissions.
//
// Build (from the project folder):
//
//	bash plugins/build.sh summary      ->  plugins/summary.zip
//
// Configuration (Settings › Plugins):
//
//	{"time": "20:00", "top": 5}
//
// Each call uses a new instance of the module: the plugin remembers nothing
// from one minute to the next, so it decides only by looking at the time.
package main

import (
	"encoding/json"
	"fmt"
	"strings"
	"unsafe"
)

func main() {}

type entry struct {
	Domain string `json:"domain"`
	Count  uint64 `json:"count"`
}

type input struct {
	Time   string `json:"time"`
	Config struct {
		At  string `json:"time"`
		Top int    `json:"top"`
	} `json:"config"`
	Counters *struct {
		Queries uint64 `json:"queries"`
		Blocked uint64 `json:"blocked"`
	} `json:"counters"`
	Stats *struct {
		Blocked []entry `json:"blocked"`
	} `json:"stats"`
}

type alert struct {
	Title string `json:"title"`
	Text  string `json:"text"`
}

type output struct {
	Alerts []alert `json:"alerts,omitempty"`
	Log    string  `json:"log,omitempty"`
}

func decide(in input) output {
	at := in.Config.At
	if at == "" {
		at = "20:00"
	}
	if in.Time != at {
		return output{}
	}
	if in.Counters == nil {
		return output{Log: "the counters permission is missing"}
	}
	var b strings.Builder
	pct := 0.0
	if in.Counters.Queries > 0 {
		pct = float64(in.Counters.Blocked) * 100 / float64(in.Counters.Queries)
	}
	fmt.Fprintf(&b, "Queries: %d, blocked: %d (%.1f%%).", in.Counters.Queries, in.Counters.Blocked, pct)
	n := in.Config.Top
	if n <= 0 {
		n = 5
	}
	if in.Stats != nil && len(in.Stats.Blocked) > 0 {
		b.WriteString("\nMost blocked:")
		for i, e := range in.Stats.Blocked {
			if i >= n {
				break
			}
			fmt.Fprintf(&b, "\n%d. %s (%d)", i+1, e.Domain, e.Count)
		}
	}
	return output{Alerts: []alert{{Title: "Summary", Text: b.String()}}}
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
