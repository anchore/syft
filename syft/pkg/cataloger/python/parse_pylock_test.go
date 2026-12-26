package python

import (
	"testing"

	"github.com/anchore/syft/syft/file"
	"github.com/anchore/syft/syft/pkg"
	"github.com/anchore/syft/syft/pkg/cataloger/internal/pkgtest"
)

func TestParsePylock(t *testing.T) {
	// exported by "uv export --format pylock.toml"; the lock holds a forked resolution (two numpy versions),
	// a git dependency, and a directory dependency that has no version
	fixture := "testdata/pylock/uv/pylock.toml"

	locations := file.NewLocationSet(file.NewLocation(fixture))

	newPkg := func(name, version string) pkg.Package {
		return pkg.Package{
			Name:      name,
			Version:   version,
			Locations: locations,
			PURL:      "pkg:pypi/" + name + "@" + version,
			Language:  pkg.Python,
			Type:      pkg.PythonPkg,
		}
	}

	expectedPkgs := []pkg.Package{
		newPkg("certifi", "2026.11.20"),
		newPkg("numpy", "1.26.4"),
		newPkg("numpy", "2.5.5"),
		newPkg("requests", "2.31.0"),
		newPkg("urllib3", "1.26.18"),
	}

	pkgtest.TestFileParser(t, fixture, newPylockParser(DefaultCatalogerConfig()).parsePylock, expectedPkgs, nil)
}

func Test_corruptPylock(t *testing.T) {
	pylockParser := newPylockParser(DefaultCatalogerConfig())
	pkgtest.NewCatalogTester().
		FromFile(t, "testdata/glob-paths/src/pylock.toml").
		WithError().
		TestParser(t, pylockParser.parsePylock)
}

func Test_unsupportedPylockVersion(t *testing.T) {
	pylockParser := newPylockParser(DefaultCatalogerConfig())
	pkgtest.NewCatalogTester().
		FromFile(t, "testdata/pylock/unsupported-version/pylock.toml").
		WithError().
		TestParser(t, pylockParser.parsePylock)
}
