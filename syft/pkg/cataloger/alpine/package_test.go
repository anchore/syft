package alpine

import (
	"context"
	"strings"
	"testing"

	"github.com/go-test/deep"
	"github.com/google/go-cmp/cmp"
	"github.com/sergi/go-diff/diffmatchpatch"

	"github.com/anchore/packageurl-go"
	"github.com/anchore/syft/syft/file"
	"github.com/anchore/syft/syft/linux"
	"github.com/anchore/syft/syft/pkg"
)

func Test_PackageURL(t *testing.T) {
	tests := []struct {
		name     string
		metadata parsedData
		distro   linux.Release
		expected string
	}{
		{
			name: "non-alpine distro",
			metadata: parsedData{
				License: "",
				ApkDBEntry: pkg.ApkDBEntry{
					Package:      "p",
					Version:      "v",
					Architecture: "a",
				},
			},
			distro: linux.Release{
				ID:        "something else",
				VersionID: "3.4.6",
			},
			expected: "pkg:apk/something%20else/p@v?arch=a&distro=something%20else-3.4.6",
		},
		{
			name: "gocase",
			metadata: parsedData{
				License: "",
				ApkDBEntry: pkg.ApkDBEntry{
					Package:      "p",
					Version:      "v",
					Architecture: "a",
				},
			},
			distro: linux.Release{
				ID:        "alpine",
				VersionID: "3.4.6",
			},
			expected: "pkg:apk/alpine/p@v?arch=a&distro=alpine-3.4.6",
		},
		{
			name: "missing architecture",
			metadata: parsedData{
				License: "",
				ApkDBEntry: pkg.ApkDBEntry{
					Package: "p",
					Version: "v",
				},
			},
			distro: linux.Release{
				ID:        "alpine",
				VersionID: "3.4.6",
			},
			expected: "pkg:apk/alpine/p@v?distro=alpine-3.4.6",
		},
		// verify #351
		{
			metadata: parsedData{
				License: "",
				ApkDBEntry: pkg.ApkDBEntry{
					Package:      "g++",
					Version:      "v84",
					Architecture: "am86",
				},
			},
			distro: linux.Release{
				ID:        "alpine",
				VersionID: "3.4.6",
			},
			expected: "pkg:apk/alpine/g%2B%2B@v84?arch=am86&distro=alpine-3.4.6",
		},
		{
			metadata: parsedData{
				License: "",
				ApkDBEntry: pkg.ApkDBEntry{
					Package:      "g plus plus",
					Version:      "v84",
					Architecture: "am86",
				},
			},
			distro: linux.Release{
				ID:        "alpine",
				VersionID: "3.15.0",
			},
			expected: "pkg:apk/alpine/g%20plus%20plus@v84?arch=am86&distro=alpine-3.15.0",
		},
		{
			name: "add source information as qualifier",
			metadata: parsedData{
				License: "",
				ApkDBEntry: pkg.ApkDBEntry{
					Package:       "p",
					Version:       "v",
					Architecture:  "a",
					OriginPackage: "origin",
				},
			},
			distro: linux.Release{
				ID:        "alpine",
				VersionID: "3.4.6",
			},
			expected: "pkg:apk/alpine/p@v?arch=a&distro=alpine-3.4.6&upstream=origin",
		},
		{
			name: "wolfi distro",
			metadata: parsedData{
				License: "",
				ApkDBEntry: pkg.ApkDBEntry{
					Package:      "p",
					Version:      "v",
					Architecture: "a",
				},
			},
			distro: linux.Release{
				ID:        "wolfi",
				VersionID: "20221230",
			},
			expected: "pkg:apk/wolfi/p@v?arch=a&distro=wolfi-20221230",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			actual := packageURL(test.metadata.ApkDBEntry, &test.distro)
			if actual != test.expected {
				dmp := diffmatchpatch.New()
				diffs := dmp.DiffMain(test.expected, actual, true)
				t.Errorf("diff: %s", dmp.DiffPrettyText(diffs))
			}

			if test.expected == "" {
				return
			}

			// verify packageurl can parse
			purl, err := packageurl.FromString(actual)
			if err != nil {
				t.Errorf("cannot re-parse purl: %s", actual)
			}
			if purl.Name != test.metadata.Package {
				dmp := diffmatchpatch.New()
				diffs := dmp.DiffMain(test.metadata.Package, purl.Name, true)
				t.Errorf("invalid purl name: %s", dmp.DiffPrettyText(diffs))
			}
			if purl.Version != test.metadata.Version {
				dmp := diffmatchpatch.New()
				diffs := dmp.DiffMain(test.metadata.Version, purl.Version, true)
				t.Errorf("invalid purl version: %s", dmp.DiffPrettyText(diffs))
			}
			if purl.Qualifiers.Map()["arch"] != test.metadata.Architecture {
				dmp := diffmatchpatch.New()
				diffs := dmp.DiffMain(test.metadata.Architecture, purl.Qualifiers.Map()["arch"], true)
				t.Errorf("invalid purl architecture: %s", dmp.DiffPrettyText(diffs))
			}
		})
	}
}

func TestApkMetadata_FileOwner(t *testing.T) {
	tests := []struct {
		metadata pkg.ApkDBEntry
		expected []string
	}{
		{
			metadata: pkg.ApkDBEntry{
				Files: []pkg.ApkFileRecord{
					{Path: "/somewhere"},
					{Path: "/else"},
				},
			},
			expected: []string{
				"/else",
				"/somewhere",
			},
		},
		{
			metadata: pkg.ApkDBEntry{
				Files: []pkg.ApkFileRecord{
					{Path: "/somewhere"},
					{Path: ""},
				},
			},
			expected: []string{
				"/somewhere",
			},
		},
	}

	for _, test := range tests {
		t.Run(strings.Join(test.expected, ","), func(t *testing.T) {
			actual := test.metadata.OwnedFiles()
			for _, d := range deep.Equal(test.expected, actual) {
				t.Errorf("diff: %+v", d)
			}
		})
	}
}

func Test_newPackage_Licenses(t *testing.T) {
	type expectedLicense struct {
		value string
		spdx  string
	}

	tests := []struct {
		name     string
		license  string
		expected []expectedLicense
	}{
		{
			name:     "empty license",
			license:  "",
			expected: nil,
		},
		{
			name:    "single valid SPDX license",
			license: "GPL-2.0-only",
			expected: []expectedLicense{
				{value: "GPL-2.0-only", spdx: "GPL-2.0-only"},
			},
		},
		{
			name:    "valid SPDX expression kept intact",
			license: "BSD-2-Clause AND BSD-3-Clause",
			expected: []expectedLicense{
				{value: "BSD-2-Clause AND BSD-3-Clause", spdx: "BSD-2-Clause AND BSD-3-Clause"},
			},
		},
		{
			name:    "valid SPDX expression with parenthesized OR kept intact",
			license: "( Apache-2.0 OR MIT ) AND MPL-2.0",
			expected: []expectedLicense{
				{value: "( Apache-2.0 OR MIT ) AND MPL-2.0", spdx: "( Apache-2.0 OR MIT ) AND MPL-2.0"},
			},
		},
		{
			name:    "legacy space-separated license list",
			license: "MIT BSD GPL2+",
			expected: []expectedLicense{
				{value: "BSD", spdx: ""},
				{value: "GPL2+", spdx: "GPL-2.0-or-later"},
				{value: "MIT", spdx: "MIT"},
			},
		},
		{
			name:    "AND expression with non-SPDX license drops AND operator",
			license: "BSD-2-Clause AND BSD-3-Clause AND Public-Domain",
			expected: []expectedLicense{
				{value: "BSD-2-Clause", spdx: "BSD-2-Clause"},
				{value: "BSD-3-Clause", spdx: "BSD-3-Clause"},
				{value: "Public-Domain", spdx: ""},
			},
		},
		{
			name:    "OR and grouping parentheses with non-SPDX license",
			license: "( LGPL-2.0-or-later OR GPL-3.0-only ) AND custom",
			expected: []expectedLicense{
				{value: "GPL-3.0-only", spdx: "GPL-3.0-only"},
				{value: "LGPL-2.0-or-later", spdx: "LGPL-2.0-or-later"},
				{value: "custom", spdx: ""},
			},
		},
		{
			name:    "unbalanced grouping parentheses are stripped",
			license: "MIT AND (LGPL-2.1-only OR LGPL-3.0-only",
			expected: []expectedLicense{
				{value: "LGPL-2.1-only", spdx: "LGPL-2.1-only"},
				{value: "LGPL-3.0-only", spdx: "LGPL-3.0-only"},
				{value: "MIT", spdx: "MIT"},
			},
		},
		{
			name:    "lowercase conjunction operators are dropped",
			license: "BSD-2-Clause AND CC-BY-SA-4.0 and CC0-1.0",
			expected: []expectedLicense{
				{value: "BSD-2-Clause", spdx: "BSD-2-Clause"},
				{value: "CC-BY-SA-4.0", spdx: "CC-BY-SA-4.0"},
				{value: "CC0-1.0", spdx: "CC0-1.0"},
			},
		},
		{
			name:    "space-separated list preserves WITH exception clause",
			license: "GFDL-1.3-or-later GPL-2.0-or-later WITH Font-exception-2.0",
			expected: []expectedLicense{
				{value: "GFDL-1.3-or-later", spdx: "GFDL-1.3-or-later"},
				{value: "GPL-2.0-or-later WITH Font-exception-2.0", spdx: "GPL-2.0-or-later WITH Font-exception-2.0"},
			},
		},
		{
			name:    "non-SPDX WITH exception stays paired with its license",
			license: "GPL-2.0-or-later WITH OpenSSL-Exception AND Public-Domain",
			expected: []expectedLicense{
				{value: "GPL-2.0-or-later WITH OpenSSL-Exception", spdx: ""},
				{value: "Public-Domain", spdx: ""},
			},
		},
		{
			name:    "WITH after parenthesized group does not attach to a single member",
			license: "(GPL-2.0-only AND LGPL-2.1-or-later) WITH OpenSSL-Exception",
			expected: []expectedLicense{
				{value: "GPL-2.0-only", spdx: "GPL-2.0-only"},
				{value: "LGPL-2.1-or-later", spdx: "LGPL-2.1-or-later"},
				{value: "OpenSSL-Exception", spdx: ""},
			},
		},
		{
			name:    "internal balanced parentheses in a license name are preserved",
			license: "osf-1990(variant)",
			expected: []expectedLicense{
				{value: "osf-1990(variant)", spdx: ""},
			},
		},
		{
			name:     "bare operators produce no licenses",
			license:  "AND OR WITH ()",
			expected: nil,
		},
	}

	ctx := context.Background()
	dbLocation := file.NewLocation("/lib/apk/db/installed")

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			p := newPackage(ctx, parsedData{
				License: test.license,
				ApkDBEntry: pkg.ApkDBEntry{
					Package: "testpkg",
					Version: "1.0.0-r0",
				},
			}, nil, dbLocation)

			var actual []expectedLicense
			for _, l := range p.Licenses.ToSlice() {
				actual = append(actual, expectedLicense{
					value: l.Value,
					spdx:  l.SPDXExpression,
				})
			}

			if diff := cmp.Diff(test.expected, actual, cmp.AllowUnexported(expectedLicense{})); diff != "" {
				t.Errorf("unexpected licenses (-want +got):\n%s", diff)
			}
		})
	}
}
