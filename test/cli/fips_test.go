package cli

import (
	"debug/buildinfo"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// a frozen (validated) Go Cryptographic Module snapshot, e.g. "v1.0.0-c2097c7c"; this deliberately
// excludes "latest" (the unvalidated in-tree module) and "off".
var frozenFIPSModuleVersion = regexp.MustCompile(`^v\d+\.\d+\.\d+(-[0-9a-f]+)?$`)

// TestSnapshotBinariesAreFIPSBuilds verifies every snapshot binary was built against a frozen Go
// Cryptographic Module (GOFIPS140 in .goreleaser.yaml) but leaves FIPS 140-3 mode off by default
// (go:debug directive in cmd/syft/main.go), so that users must opt in with GODEBUG=fips140=on.
func TestSnapshotBinariesAreFIPSBuilds(t *testing.T) {
	hostBin := os.Getenv("SYFT_BINARY_LOCATION")
	if hostBin == "" {
		// without a snapshot the test helpers fall back to a plain "go build", which is not a release build
		t.Skip("SYFT_BINARY_LOCATION is not set: FIPS build settings only apply to goreleaser snapshot builds")
	}

	// the snapshot dir holds one dir per target: snapshot/<id>_<os>_<arch>/syft[.exe]
	// (match the binaries exactly: goreleaser also writes non-binaries here, e.g. snapshot/homebrew/syft.rb)
	var bins []string
	for _, name := range []string{"syft", "syft.exe"} {
		matches, err := filepath.Glob(filepath.Join(filepath.Dir(filepath.Dir(hostBin)), "*", name))
		require.NoError(t, err)
		bins = append(bins, matches...)
	}
	require.Contains(t, bins, hostBin)

	for _, bin := range bins {
		t.Run(filepath.Base(filepath.Dir(bin)), func(t *testing.T) {
			info, err := buildinfo.ReadFile(bin)
			require.NoError(t, err)

			settings := map[string]string{}
			for _, s := range info.Settings {
				settings[s.Key] = s.Value
			}

			assert.Regexp(t, frozenFIPSModuleVersion, settings["GOFIPS140"], "binary must be built with a frozen FIPS module (GOFIPS140)")
			assert.Contains(t, strings.Split(settings["DefaultGODEBUG"], ","), "fips140=off", "FIPS mode must be opt-in, not on by default")
		})
	}
}

// TestFIPSModeAtRuntime verifies the binary starts in each FIPS mode: when the user opts in the module runs its
// integrity check and known-answer self-tests during init and aborts the process if any fail.
func TestFIPSModeAtRuntime(t *testing.T) {
	if os.Getenv("SYFT_BINARY_LOCATION") == "" {
		t.Skip("SYFT_BINARY_LOCATION is not set: FIPS build settings only apply to goreleaser snapshot builds")
	}

	tests := []struct {
		name string
		env  map[string]string
	}{
		{
			name: "default (fips140=off from the build)",
		},
		{
			name: "opt in",
			env:  map[string]string{"GODEBUG": "fips140=on"},
		},
		{
			name: "opt in, strict",
			env:  map[string]string{"GODEBUG": "fips140=only"},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			cmd, stdout, stderr := runSyft(t, test.env, "version")
			assertInOutput("Version:")(t, stdout, stderr, cmd.ProcessState.ExitCode())
			assertSuccessfulReturnCode(t, stdout, stderr, cmd.ProcessState.ExitCode())
		})
	}
}
