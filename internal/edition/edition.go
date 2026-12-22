// Package edition: product name, edition and version of the binary.
package edition

// Product: the product name, written only here (pages, titles, logs).
const Product = "nodusDNS"

// Version: version (git describe) and BuildDate: build date
// (YYYY-MM-DD). Set by deploy/build.sh with -ldflags -X.
var (
	Version   = "dev-build"
	BuildDate = ""
)

const (
	id   = "community"
	name = "Community"
)

// Name: name of the edition, as shown in the pages.
func Name() string { return name }

// ID: short, for logs, CSS classes and file names.
func ID() string { return id }
