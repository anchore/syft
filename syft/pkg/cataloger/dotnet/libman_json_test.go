package dotnet

import (
	"io"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/anchore/syft/syft/file"
)

func TestLibmanJSONPackages(t *testing.T) {
	const doc = `{
  "version": "1.0",
  "defaultProvider": "jsdelivr",
  "libraries": [
    { "library": "jquery@3.3.1", "destination": "wwwroot/lib/jquery/" },
    { "library": "@popperjs/core@2.11.8", "destination": "wwwroot/lib/popper/" },
    { "library": "@microsoft/signalr@8.0.7", "destination": "wwwroot/lib/signalr/" },
    { "library": "@aspnet/signalr", "destination": "wwwroot/lib/signalr-old/" },
    { "provider": "filesystem", "library": "vendor", "destination": "wwwroot/lib/lodash/" }
  ]
}`

	loc := file.NewLocation("/app/libman.json")
	lm, err := newLibmanJSON(file.NewLocationReadCloser(loc, io.NopCloser(strings.NewReader(doc))))
	require.NoError(t, err)

	type entry struct {
		name    string
		version string
		purl    string
	}

	var got []entry
	for _, p := range lm.packages() {
		got = append(got, entry{name: p.Name, version: p.Version, purl: p.PURL})
	}

	// a scoped library keeps its scope in the name and carries it in the PURL namespace; the
	// unversioned entry and the filesystem provider are still skipped
	require.Equal(t, []entry{
		{name: "jquery", version: "3.3.1", purl: "pkg:npm/jquery@3.3.1"},
		{name: "@popperjs/core", version: "2.11.8", purl: "pkg:npm/%40popperjs/core@2.11.8"},
		{name: "@microsoft/signalr", version: "8.0.7", purl: "pkg:npm/%40microsoft/signalr@8.0.7"},
	}, got)
}

func TestSplitLibmanLibrary(t *testing.T) {
	tests := []struct {
		name    string
		library string
		wantPkg string
		wantVer string
		wantOk  bool
	}{
		{
			name:    "unscoped name",
			library: "jquery@3.3.1",
			wantPkg: "jquery",
			wantVer: "3.3.1",
			wantOk:  true,
		},
		{
			name:    "scoped name",
			library: "@angular/cli@1.0.0",
			wantPkg: "@angular/cli",
			wantVer: "1.0.0",
			wantOk:  true,
		},
		{
			name:    "name containing at signs",
			library: "My@Random@Library@1.0.0-preview3-final",
			wantPkg: "My@Random@Library",
			wantVer: "1.0.0-preview3-final",
			wantOk:  true,
		},
		{
			name:    "scoped name without a version",
			library: "@MyLibraryWithoutVersion",
			wantOk:  false,
		},
		{
			name:    "no version",
			library: "vendor",
			wantOk:  false,
		},
		{
			name:    "empty version",
			library: "jquery@",
			wantOk:  false,
		},
		{
			name:    "empty",
			library: "",
			wantOk:  false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			name, version, ok := splitLibmanLibrary(tt.library)
			require.Equal(t, tt.wantOk, ok)
			require.Equal(t, tt.wantPkg, name)
			require.Equal(t, tt.wantVer, version)
		})
	}
}
