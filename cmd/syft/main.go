// Release builds include the NIST-certified Go Cryptographic Module (GOFIPS140 in .goreleaser.yaml), which would
// otherwise turn FIPS 140-3 mode on by default. Keep it off unless the user opts in with GODEBUG=fips140=on.
//
//go:debug fips140=off
package main

import (
	_ "modernc.org/sqlite"

	"github.com/anchore/clio"
	"github.com/anchore/syft/cmd/syft/cli"
	"github.com/anchore/syft/cmd/syft/internal"
)

// applicationName is the non-capitalized name of the application (do not change this)
const applicationName = "syft"

// all variables here are provided as build-time arguments, with clear default values
var (
	version        = internal.NotProvided
	buildDate      = internal.NotProvided
	gitCommit      = internal.NotProvided
	gitDescription = internal.NotProvided
)

func main() {
	app := cli.Application(
		clio.Identification{
			Name:           applicationName,
			Version:        version,
			BuildDate:      buildDate,
			GitCommit:      gitCommit,
			GitDescription: gitDescription,
		},
	)

	app.Run()
}
