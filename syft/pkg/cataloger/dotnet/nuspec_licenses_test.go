package dotnet

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/anchore/syft/syft/artifact"
	"github.com/anchore/syft/syft/file"
	"github.com/anchore/syft/syft/pkg"
	"github.com/anchore/syft/syft/pkg/cataloger/internal/pkgtest"
)

const testMITLicenseText = `MIT License

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
`

func writeTestFile(t *testing.T, root, rel, content string) {
	t.Helper()
	full := filepath.Join(root, filepath.FromSlash(rel))
	require.NoError(t, os.MkdirAll(filepath.Dir(full), 0o755))
	require.NoError(t, os.WriteFile(full, []byte(content), 0o600))
}

func assertRelationshipsMatchPackages(t *testing.T, pkgs []pkg.Package, rels []artifact.Relationship) {
	t.Helper()
	byID := make(map[artifact.ID]pkg.Package, len(pkgs))
	for _, p := range pkgs {
		byID[p.ID()] = p
	}
	for _, rel := range rels {
		fromPkg, ok := rel.From.(pkg.Package)
		require.True(t, ok, "expected From to be pkg.Package")
		matchedFrom, exists := byID[fromPkg.ID()]
		assert.Truef(t, exists, "relationship From ID %q (%s@%s) missing from cataloged packages", fromPkg.ID(), fromPkg.Name, fromPkg.Version)
		if exists {
			assert.Equal(t, matchedFrom.Licenses.ToSlice(), fromPkg.Licenses.ToSlice(), "From licenses out of sync for %s", fromPkg.Name)
		}

		toPkg, ok := rel.To.(pkg.Package)
		require.True(t, ok, "expected To to be pkg.Package")
		matchedTo, exists := byID[toPkg.ID()]
		assert.Truef(t, exists, "relationship To ID %q (%s@%s) missing from cataloged packages", toPkg.ID(), toPkg.Name, toPkg.Version)
		if exists {
			assert.Equal(t, matchedTo.Licenses.ToSlice(), toPkg.Licenses.ToSlice(), "To licenses out of sync for %s", toPkg.Name)
		}
	}
}

func TestParseNuspec(t *testing.T) {
	tests := []struct {
		name    string
		input   string
		want    *nuspecMetadata
		wantErr bool
	}{
		{
			name: "namespaced expression and licenseUrl",
			input: `<?xml version="1.0" encoding="utf-8"?>
<package xmlns="http://schemas.microsoft.com/packaging/2013/05/nuspec.xsd">
  <metadata>
    <id>Newtonsoft.Json</id>
    <version>13.0.1</version>
    <license type="expression">MIT</license>
    <licenseUrl>https://licenses.nuget.org/MIT</licenseUrl>
  </metadata>
</package>`,
			want: &nuspecMetadata{
				ID:         "Newtonsoft.Json",
				Version:    "13.0.1",
				License:    nuspecLicense{Type: "expression", Value: "MIT"},
				LicenseURL: "https://licenses.nuget.org/MIT",
			},
		},
		{
			name: "un-namespaced compound expression",
			input: `<package>
  <metadata>
    <id>Compound.Pkg</id>
    <version>2.1.0</version>
    <license type="expression">Apache-2.0 OR MIT</license>
  </metadata>
</package>`,
			want: &nuspecMetadata{
				ID:      "Compound.Pkg",
				Version: "2.1.0",
				License: nuspecLicense{Type: "expression", Value: "Apache-2.0 OR MIT"},
			},
		},
		{
			name: "utf8 BOM prefixed nuspec",
			input: "\xEF\xBB\xBF" + `<?xml version="1.0" encoding="utf-8"?>
<package xmlns="http://schemas.microsoft.com/packaging/2012/06/nuspec.xsd">
  <metadata>
    <id>Bom.Pkg</id>
    <version>1.0.0</version>
    <license type="expression">Apache-2.0</license>
  </metadata>
</package>`,
			want: &nuspecMetadata{
				ID:      "Bom.Pkg",
				Version: "1.0.0",
				License: nuspecLicense{Type: "expression", Value: "Apache-2.0"},
			},
		},
		{
			name: "license file with deprecated aka.ms licenseUrl",
			input: `<package xmlns="http://schemas.microsoft.com/packaging/2013/05/nuspec.xsd">
  <metadata>
    <id>File.Pkg</id>
    <version>3.0.0</version>
    <license type="file">LICENSE.txt</license>
    <licenseUrl>https://aka.ms/deprecateLicenseUrl</licenseUrl>
  </metadata>
</package>`,
			want: &nuspecMetadata{
				ID:         "File.Pkg",
				Version:    "3.0.0",
				License:    nuspecLicense{Type: "file", Value: "LICENSE.txt"},
				LicenseURL: "https://aka.ms/deprecateLicenseUrl",
			},
		},
		{
			name: "legacy licenseUrl only",
			input: `<package>
  <metadata>
    <id>Legacy.Pkg</id>
    <version>1.2.3</version>
    <licenseUrl>https://opensource.org/licenses/MIT</licenseUrl>
  </metadata>
</package>`,
			want: &nuspecMetadata{
				ID:         "Legacy.Pkg",
				Version:    "1.2.3",
				LicenseURL: "https://opensource.org/licenses/MIT",
			},
		},
		{
			name:    "malformed XML",
			input:   `<package><metadata><id>Broken</metadata>`,
			wantErr: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := parseNuspec(strings.NewReader(tt.input))
			if tt.wantErr {
				require.Error(t, err)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tt.want, got)
		})
	}
}

func TestCleanNuspecLicensePath(t *testing.T) {
	tests := []struct {
		name   string
		input  string
		want   string
		wantOK bool
	}{
		{name: "simple filename", input: "LICENSE.txt", want: "LICENSE.txt", wantOK: true},
		{name: "windows backslash", input: `docs\LICENSE.md`, want: "docs/LICENSE.md", wantOK: true},
		{name: "dot slash prefix", input: "./LICENSE.txt", want: "LICENSE.txt", wantOK: true},
		{name: "parent traversal", input: "../secret.txt", wantOK: false},
		{name: "nested parent traversal", input: "foo/../../secret.txt", wantOK: false},
		{name: "absolute unix path", input: "/etc/passwd", wantOK: false},
		{name: "windows drive path", input: `C:\secret.txt`, wantOK: false},
		{name: "empty", input: "   ", wantOK: false},
		{name: "dot", input: ".", wantOK: false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, ok := cleanNuspecLicensePath(tt.input)
			assert.Equal(t, tt.wantOK, ok)
			assert.Equal(t, tt.want, got)
		})
	}
}

func TestUsableNuspecLicenseURL(t *testing.T) {
	tests := []struct {
		name  string
		input string
		want  string
	}{
		{name: "deprecated https URL", input: "https://aka.ms/deprecateLicenseUrl", want: ""},
		{name: "deprecated http URL with trailing slash", input: "HTTP://AKA.MS/deprecateLicenseUrl/", want: ""},
		{name: "real SPDX URL", input: "https://opensource.org/licenses/MIT", want: "https://opensource.org/licenses/MIT"},
		{name: "host spoof attempt preserved as non-aka url", input: "https://evil.com/foo://aka.ms/deprecateLicenseUrl", want: "https://evil.com/foo://aka.ms/deprecateLicenseUrl"},
		{name: "whitespace only", input: "   ", want: ""},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, usableNuspecLicenseURL(tt.input))
		})
	}
}

func TestDotnetDepsBinaryCataloger_NuspecLicenses(t *testing.T) {
	dir := t.TempDir()

	writeTestFile(t, dir, "MyApp.deps.json", `{
  "runtimeTarget": { "name": ".NETCoreApp,Version=v8.0", "signature": "" },
  "targets": {
    ".NETCoreApp,Version=v8.0": {
      "MyApp/1.0.0": {
        "dependencies": {
          "Newtonsoft.Json": "13.0.1",
          "FileLic.Pkg": "2.0.0",
          "Legacy.Pkg": "1.0.0",
          "CustomUrl.Pkg": "1.0.0",
          "Traversal.Pkg": "1.0.0",
          "Corrupt.Pkg": "1.0.0"
        },
        "runtime": { "MyApp.dll": {} }
      },
      "Newtonsoft.Json/13.0.1": {},
      "FileLic.Pkg/2.0.0": {},
      "Legacy.Pkg/1.0.0": {},
      "CustomUrl.Pkg/1.0.0": {},
      "Traversal.Pkg/1.0.0": {},
      "Corrupt.Pkg/1.0.0": {}
    }
  },
  "libraries": {
    "MyApp/1.0.0": { "type": "project", "serviceable": false, "sha512": "" },
    "Newtonsoft.Json/13.0.1": { "type": "package", "serviceable": true, "sha512": "sha512-aaa=" },
    "FileLic.Pkg/2.0.0": { "type": "package", "serviceable": true, "sha512": "sha512-bbb=" },
    "Legacy.Pkg/1.0.0": { "type": "package", "serviceable": true, "sha512": "sha512-ccc=" },
    "CustomUrl.Pkg/1.0.0": { "type": "package", "serviceable": true, "sha512": "sha512-ddd=" },
    "Traversal.Pkg/1.0.0": { "type": "package", "serviceable": true, "sha512": "sha512-eee=" },
    "Corrupt.Pkg/1.0.0": { "type": "package", "serviceable": true, "sha512": "sha512-fff=" }
  }
}`)

	// Case-insensitive ID lookup + UTF-8 BOM + namespaced expression + real URL
	writeTestFile(t, dir, "packages/newtonsoft.json/13.0.1/newtonsoft.json.nuspec", "\xEF\xBB\xBF"+`<?xml version="1.0" encoding="utf-8"?>
<package xmlns="http://schemas.microsoft.com/packaging/2013/05/nuspec.xsd">
  <metadata>
    <id>Newtonsoft.Json</id>
    <version>13.0.1</version>
    <license type="expression">MIT</license>
    <licenseUrl>https://licenses.nuget.org/MIT</licenseUrl>
  </metadata>
</package>`)

	// File-based license + deprecated aka.ms URL (which must be suppressed)
	writeTestFile(t, dir, "packages/filelic.pkg/2.0.0/filelic.pkg.nuspec", `<package xmlns="http://schemas.microsoft.com/packaging/2013/05/nuspec.xsd">
  <metadata>
    <id>filelic.pkg</id>
    <version>2.0.0</version>
    <license type="file">LICENSE.txt</license>
    <licenseUrl>https://aka.ms/deprecateLicenseUrl</licenseUrl>
  </metadata>
</package>`)
	writeTestFile(t, dir, "packages/filelic.pkg/2.0.0/LICENSE.txt", testMITLicenseText)

	// Legacy licenseUrl mapped to SPDX ID
	writeTestFile(t, dir, "packages/legacy.pkg/1.0.0/legacy.pkg.nuspec", `<package>
  <metadata>
    <id>Legacy.Pkg</id>
    <version>1.0.0</version>
    <licenseUrl>https://opensource.org/licenses/BSD-3-Clause</licenseUrl>
  </metadata>
</package>`)

	// Custom non-SPDX licenseUrl
	writeTestFile(t, dir, "packages/customurl.pkg/1.0.0/customurl.pkg.nuspec", `<package>
  <metadata>
    <id>CustomUrl.Pkg</id>
    <version>1.0.0</version>
    <licenseUrl>https://example.com/custom-license</licenseUrl>
  </metadata>
</package>`)

	// Traversal path in <license type="file"> must be rejected
	writeTestFile(t, dir, "packages/traversal.pkg/1.0.0/traversal.pkg.nuspec", `<package>
  <metadata>
    <id>Traversal.Pkg</id>
    <version>1.0.0</version>
    <license type="file">../secret.txt</license>
    <licenseUrl>https://aka.ms/deprecateLicenseUrl</licenseUrl>
  </metadata>
</package>`)
	writeTestFile(t, dir, "packages/traversal.pkg/secret.txt", testMITLicenseText)

	// Corrupt XML must not break cataloging
	writeTestFile(t, dir, "packages/corrupt.pkg/1.0.0/corrupt.pkg.nuspec", `<package><metadata><id>Corrupt.Pkg`)

	cfg := CatalogerConfig{
		DepPackagesMustHaveDLL:  false,
		DepPackagesMustClaimDLL: false,
	}

	pkgtest.NewCatalogTester().
		FromDirectory(t, dir).
		ExpectsAssertion(func(t *testing.T, pkgs []pkg.Package, rels []artifact.Relationship) {
			require.NotEmpty(t, rels)
			assertRelationshipsMatchPackages(t, pkgs, rels)

			byName := make(map[string]pkg.Package, len(pkgs))
			for _, p := range pkgs {
				byName[p.Name] = p
			}

			newton := byName["Newtonsoft.Json"]
			newtonLics := newton.Licenses.ToSlice()
			require.Len(t, newtonLics, 1)
			assert.Equal(t, "MIT", newtonLics[0].SPDXExpression)
			assert.Equal(t, "MIT", newtonLics[0].Value)
			assert.Equal(t, []string{"https://licenses.nuget.org/MIT"}, newtonLics[0].URLs)
			assert.Equal(t, []string{"MyApp.deps.json"}, func() []string {
				locs := newton.Locations.ToSlice()
				out := make([]string, 0, len(locs))
				for _, l := range locs {
					out = append(out, l.RealPath)
				}
				return out
			}())

			filePkg := byName["FileLic.Pkg"]
			fileLics := filePkg.Licenses.ToSlice()
			require.NotEmpty(t, fileLics)
			assert.Equal(t, "MIT", fileLics[0].Value)
			assert.Empty(t, fileLics[0].URLs)
			require.NotEmpty(t, fileLics[0].Locations.ToSlice())
			assert.Equal(t, "packages/filelic.pkg/2.0.0/LICENSE.txt", fileLics[0].Locations.ToSlice()[0].RealPath)

			legacyPkg := byName["Legacy.Pkg"]
			legacyLics := legacyPkg.Licenses.ToSlice()
			require.Len(t, legacyLics, 1)
			assert.Equal(t, "BSD-3-Clause", legacyLics[0].SPDXExpression)
			assert.Equal(t, []string{"https://opensource.org/licenses/BSD-3-Clause"}, legacyLics[0].URLs)

			customPkg := byName["CustomUrl.Pkg"]
			customLics := customPkg.Licenses.ToSlice()
			require.Len(t, customLics, 1)
			assert.Empty(t, customLics[0].SPDXExpression)
			assert.Equal(t, []string{"https://example.com/custom-license"}, customLics[0].URLs)

			assert.True(t, byName["Traversal.Pkg"].Licenses.Empty())
			assert.True(t, byName["Corrupt.Pkg"].Licenses.Empty())
		}).
		TestCataloger(t, NewDotnetDepsBinaryCataloger(cfg))
}

func TestDotnetPackagesLockCataloger_NuspecLicenses(t *testing.T) {
	dir := t.TempDir()

	writeTestFile(t, dir, "packages.lock.json", `{
  "version": 1,
  "dependencies": {
    "net8.0": {
      "Parent.Pkg": {
        "type": "Direct",
        "requested": "[1.0.0, )",
        "resolved": "1.0.0",
        "contentHash": "sha512-parent=",
        "dependencies": {
          "Child.Pkg": "2.0.0"
        }
      },
      "Child.Pkg": {
        "type": "Transitive",
        "resolved": "2.0.0",
        "contentHash": "sha512-child="
      }
    }
  }
}`)

	writeTestFile(t, dir, ".nuget/packages/parent.pkg/1.0.0/parent.pkg.nuspec", `<package xmlns="http://schemas.microsoft.com/packaging/2013/05/nuspec.xsd">
  <metadata>
    <id>parent.pkg</id>
    <version>1.0.0</version>
    <license type="expression">Apache-2.0 OR MIT</license>
  </metadata>
</package>`)

	writeTestFile(t, dir, ".nuget/packages/child.pkg/2.0.0/child.pkg.nuspec", `<package>
  <metadata>
    <id>Child.Pkg</id>
    <version>2.0.0</version>
    <license type="expression">MIT</license>
  </metadata>
</package>`)

	pkgtest.NewCatalogTester().
		FromDirectory(t, dir).
		ExpectsAssertion(func(t *testing.T, pkgs []pkg.Package, rels []artifact.Relationship) {
			require.Len(t, pkgs, 2)
			require.Len(t, rels, 1)
			assertRelationshipsMatchPackages(t, pkgs, rels)

			byName := make(map[string]pkg.Package, len(pkgs))
			for _, p := range pkgs {
				byName[p.Name] = p
			}

			parentLics := byName["Parent.Pkg"].Licenses.ToSlice()
			require.Len(t, parentLics, 1)
			assert.Equal(t, "Apache-2.0 OR MIT", parentLics[0].SPDXExpression)

			childLics := byName["Child.Pkg"].Licenses.ToSlice()
			require.Len(t, childLics, 1)
			assert.Equal(t, "MIT", childLics[0].SPDXExpression)
		}).
		TestCataloger(t, NewDotnetPackagesLockCataloger())
}

func TestNuspecLicenseIndex_DirectoryFallback(t *testing.T) {
	nuspecLoc := file.NewLocation("packages/newtonsoft.json/13.0.1/newtonsoft.json.nuspec")
	idx := &nuspecLicenseIndex{
		byNameVersion: map[string][]nuspecEntry{},
		byName: map[string][]nuspecEntry{
			"newtonsoft.json": {
				{
					id:       "Newtonsoft.Json",
					version:  "13.0.1",
					dir:      "packages/newtonsoft.json/13.0.1",
					licenses: []pkg.License{pkg.NewLicenseFromFieldsWithContext(t.Context(), "MIT", "", &nuspecLoc)},
				},
			},
		},
	}

	peInDir := pkg.Package{
		Name:      "Newtonsoft.Json",
		Version:   "13.0.1.0",
		Type:      pkg.DotnetPkg,
		Locations: file.NewLocationSet(file.NewLocation("packages/newtonsoft.json/13.0.1/lib/net6.0/Newtonsoft.Json.dll")),
	}
	got := idx.licensesFor(peInDir)
	require.Len(t, got, 1)
	assert.Equal(t, "MIT", got[0].SPDXExpression)

	peOutsideDir := pkg.Package{
		Name:      "Newtonsoft.Json",
		Version:   "12.0.3.0",
		Type:      pkg.DotnetPkg,
		Locations: file.NewLocationSet(file.NewLocation("app/Newtonsoft.Json.dll")),
	}
	assert.Empty(t, idx.licensesFor(peOutsideDir))
}
