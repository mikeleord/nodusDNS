//go:build wasip1

// Test plugin for the tests: counts the rounds made by the same instance and
// writes it in the banner ("round N"). With "trap" in the configuration it
// panics (trap), with "slow" it never answers (it goes over the maximum time).
package main

import (
	"bytes"
	"strconv"
	"unsafe"
)

func main() {}

var (
	rounds int
	keep   [][]byte
)

//go:wasmexport nd_alloc
func ndAlloc(n int32) int32 {
	b := make([]byte, n)
	keep = append(keep[:0], b)
	return int32(uintptr(unsafe.Pointer(unsafe.SliceData(b))))
}

//go:wasmexport nd_tick
func ndTick(ptr, n int32) int64 {
	in := unsafe.Slice((*byte)(unsafe.Pointer(uintptr(ptr))), n)
	if bytes.Contains(in, []byte(`"trap":true`)) {
		panic("trap")
	}
	if bytes.Contains(in, []byte(`"slow":true`)) {
		for {
		}
	}
	rounds++
	b := []byte(`{"banner":"round ` + strconv.Itoa(rounds) + `"}`)
	keep = append(keep, b)
	return int64(uintptr(unsafe.Pointer(unsafe.SliceData(b))))<<32 | int64(len(b))
}
