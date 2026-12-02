package pkgconfig

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/anchore/syft/syft/file"
	"github.com/anchore/syft/syft/pkg"
	"github.com/anchore/syft/syft/pkg/cataloger/internal/pkgtest"
)

func TestParsePkgConfig(t *testing.T) {
	tests := []struct {
		Fixture     string
		ExpectedPkg pkg.Package
	}{
		{
			Fixture: "testdata/pkgconfig/glib-2.0.pc",
			ExpectedPkg: pkg.Package{
				Name:    "glib-2.0",
				Version: "2.76.6",
				PURL:    "pkg:pkg-config/glib-2.0@2.76.6",
				Type:    pkg.PkgConfigPkg,
				Metadata: pkg.PkgConfigPackage{
					Name:        "glib-2.0",
					Version:     "2.76.6",
					Description: "C Utility Library",
					URL:         "https://www.gtk.org",
					Requires: map[string]string{
						"libpcre2-8": ">= 10.42",
					},
				},
			},
		},
		{
			Fixture: "testdata/pkgconfig/zlib.pc",
			ExpectedPkg: pkg.Package{
				Name:    "zlib",
				Version: "1.2.13",
				PURL:    "pkg:pkg-config/zlib@1.2.13",
				Type:    pkg.PkgConfigPkg,
				Metadata: pkg.PkgConfigPackage{
					Name:        "zlib",
					Version:     "1.2.13",
					Description: "zlib compression library",
					URL:         "https://www.zlib.net",
				},
			},
		},
		{
			Fixture: "testdata/pkgconfig/foo.pc",
			ExpectedPkg: pkg.Package{
				Name:    "foo",
				Version: "1.0.0",
				PURL:    "pkg:pkg-config/foo@1.0.0",
				Type:    pkg.PkgConfigPkg,
				Metadata: pkg.PkgConfigPackage{
					Name:        "foo",
					Version:     "1.0.0",
					Description: "an example library installed under /usr/local",
					URL:         "https://example.com/foo",
					Requires: map[string]string{
						"glib-2.0":    ">= 2.56",
						"gobject-2.0": "",
						"libpcre2-8":  "",
					},
				},
			},
		},
	}

	for _, test := range tests {
		t.Run(test.Fixture, func(t *testing.T) {
			test.ExpectedPkg.Locations.Add(file.NewLocation(test.Fixture))
			pkgtest.TestFileParser(t, test.Fixture, parsePkgConfig, []pkg.Package{test.ExpectedPkg}, nil)
		})
	}
}

func TestParsePkgConfig_noPackageName(t *testing.T) {
	pkgtest.NewCatalogTester().
		FromFile(t, "testdata/pkgconfig/empty.pc").
		WithErrorAssertion(require.NoError).
		Expects(nil, nil).
		TestParser(t, parsePkgConfig)
}

func Test_parseRequirement(t *testing.T) {
	tests := []struct {
		name            string
		input           string
		expectedName    string
		expectedVersion string
	}{
		{
			name:            "requirement with >= constraint",
			input:           "glib-2.0 >= 2.56",
			expectedName:    "glib-2.0",
			expectedVersion: ">= 2.56",
		},
		{
			name:            "requirement with == constraint",
			input:           "foo == 1.0.0",
			expectedName:    "foo",
			expectedVersion: "== 1.0.0",
		},
		{
			name:            "requirement without constraint",
			input:           "gobject-2.0",
			expectedName:    "gobject-2.0",
			expectedVersion: "",
		},
		{
			name:            "requirement with complex constraint",
			input:           "libpcre2-8 >= 10.42, < 11.0",
			expectedName:    "libpcre2-8",
			expectedVersion: ">= 10.42, < 11.0",
		},
		{
			name:            "requirement with extra whitespace",
			input:           "  foo   ==   1.0.0  ",
			expectedName:    "foo",
			expectedVersion: "==   1.0.0",
		},
		{
			name:            "empty string",
			input:           "",
			expectedName:    "",
			expectedVersion: "",
		},
		{
			name:            "whitespace only",
			input:           "   ",
			expectedName:    "",
			expectedVersion: "",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			actualName, actualVersion := parseRequirement(test.input)
			assert.Equal(t, test.expectedName, actualName)
			assert.Equal(t, test.expectedVersion, actualVersion)
		})
	}
}
