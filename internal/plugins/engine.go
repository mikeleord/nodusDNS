package plugins

import (
	"runtime"

	"github.com/tetratelabs/wazero"
)

// engineConfig picks the wazero engine and says why.
//
// The compiler writes code into memory and then makes it executable: with
// MemoryDenyWriteExecute (nodusdns.service) the kernel forbids it and wazero, if
// forced, panics. So: executable memory test (the same wazero
// does); if it fails, interpreter; if it passes, wazero's automatic choice
// (compiler on amd64 and arm64). The compiler is never forced.
func engineConfig() (wazero.RuntimeConfig, string) {
	if err := probeExec(); err != nil {
		return wazero.NewRuntimeConfigInterpreter(),
			"interpreter (executable memory forbidden: " + err.Error() +
				"; happens with systemd MemoryDenyWriteExecute)"
	}
	switch runtime.GOARCH {
	case "amd64", "arm64":
		return wazero.NewRuntimeConfig(), "compiler (executable memory allowed)"
	}
	return wazero.NewRuntimeConfigInterpreter(), "interpreter (" + runtime.GOARCH + " has no compiler)"
}
