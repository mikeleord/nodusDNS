//go:build wasip1

// Example plugin «Scheduled blocking»: blocks services or domains at certain hours
// of certain days (for example no social networks after 22).
//
// Build (from the project folder):
//
//	bash plugins/build.sh schedule   ->  plugins/schedule.zip
//
// Configuration (Settings › Plugins):
//
//	{"rules": [
//	  {"days": ["mon","tue","wed","thu","fri"], "from": "22:00", "to": "07:00",
//	   "services": ["tiktok", "instagram"], "domains": ["example.com"]}
//	]}
//
// "from" > "to" means the time slot goes past midnight: it applies to the
// day it starts (Monday 22:00 -> Tuesday 07:00 is a Monday rule).
package main

import (
	"encoding/json"
	"unsafe"
)

func main() {}

type rule struct {
	Days     []string `json:"days"`
	From     string   `json:"from"`
	To       string   `json:"to"`
	Services []string `json:"services"`
	Domains  []string `json:"domains"`
}

type input struct {
	Time   string `json:"time"`
	Day    string `json:"day"`
	Config struct {
		Rules []rule `json:"rules"`
	} `json:"config"`
}

type output struct {
	Block    []string `json:"block"`
	Services []string `json:"services"`
	Log      string   `json:"log,omitempty"`
}

var order = []string{"sun", "mon", "tue", "wed", "thu", "fri", "sat"}

func yesterday(d string) string {
	for i, x := range order {
		if x == d {
			return order[(i+6)%7]
		}
	}
	return ""
}

func has(list []string, d string) bool {
	if len(list) == 0 {
		return true // no day given = every day
	}
	for _, x := range list {
		if x == d {
			return true
		}
	}
	return false
}

// active: the rule applies now (times "HH:MM", string comparison).
func active(r rule, day, now string) bool {
	if r.From == "" || r.To == "" {
		return false
	}
	if r.From <= r.To { // same day
		return has(r.Days, day) && now >= r.From && now < r.To
	}
	// goes past midnight: evening of the given day or morning of the next day
	return (has(r.Days, day) && now >= r.From) || (has(r.Days, yesterday(day)) && now < r.To)
}

func decide(in input) output {
	var out output
	for _, r := range in.Config.Rules {
		if active(r, in.Day, in.Time) {
			out.Services = append(out.Services, r.Services...)
			out.Block = append(out.Block, r.Domains...)
		}
	}
	return out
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
