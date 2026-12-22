//go:build !linux

package plugins

import "errors"

// probeExec: outside Linux it is not tried; the interpreter is used.
func probeExec() error { return errors.New("probe not available on this system") }
