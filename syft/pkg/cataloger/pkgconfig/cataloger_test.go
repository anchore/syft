package pkgconfig

import (
	"testing"

	"github.com/anchore/syft/syft/file"
	"github.com/anchore/syft/syft/pkg"
	"github.com/anchore/syft/syft/pkg/cataloger/internal/pkgtest"
)

func Test_PackageCataloger_Globs(t *testing.T) {
	tests := []struct {
		name     string
		fixture  string
		expected []string
	}{
		{
			name:    "obtain package files",
			fixture: "testdata/glob-paths",
			expected: []string{
				"pkgconfig/glib-2.0.pc",
			},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			pkgtest.NewCatalogTester().
				FromDirectory(t, test.fixture).
				ExpectsResolverContentQueries(test.expected).
				TestCataloger(t, NewPackageCataloger())
		})
	}
}

func Test_PackageCataloger(t *testing.T) {
	pkgtest.TestCataloger(t, "testdata/pkgconfig", NewPackageCataloger(), []pkg.Package{
		{
			Name:      "foo",
			Version:   "1.0.0",
			PURL:      "pkg:pkg-config/foo@1.0.0",
			Type:      pkg.PkgConfigPkg,
			Locations: file.NewLocationSet(file.NewLocation("foo.pc")),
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
		{
			Name:      "glib-2.0",
			Version:   "2.76.6",
			PURL:      "pkg:pkg-config/glib-2.0@2.76.6",
			Type:      pkg.PkgConfigPkg,
			Locations: file.NewLocationSet(file.NewLocation("glib-2.0.pc")),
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
		{
			Name:      "zlib",
			Version:   "1.2.13",
			PURL:      "pkg:pkg-config/zlib@1.2.13",
			Type:      pkg.PkgConfigPkg,
			Locations: file.NewLocationSet(file.NewLocation("zlib.pc")),
			Metadata: pkg.PkgConfigPackage{
				Name:        "zlib",
				Version:     "1.2.13",
				Description: "zlib compression library",
				URL:         "https://www.zlib.net",
			},
		},
	}, nil)
}
