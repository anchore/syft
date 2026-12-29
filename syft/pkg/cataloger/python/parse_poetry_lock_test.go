package python

import (
	"context"
	"testing"

	"github.com/anchore/syft/syft/artifact"
	"github.com/anchore/syft/syft/file"
	"github.com/anchore/syft/syft/pkg"
	"github.com/anchore/syft/syft/pkg/cataloger/internal/pkgtest"
)

func TestParsePoetryLock(t *testing.T) {
	fixture := "testdata/poetry/dev-deps/poetry.lock"
	locations := file.NewLocationSet(file.NewLocation(fixture))
	expectedPkgs := []pkg.Package{
		{
			Name:      "added-value",
			Version:   "0.14.2",
			PURL:      "pkg:pypi/added-value@0.14.2",
			Locations: locations,
			Language:  pkg.Python,
			Type:      pkg.PythonPkg,
			Metadata: pkg.PythonPoetryLockEntry{
				Digests: []file.Digest{
					{Algorithm: "sha256", Value: "8c886aee74635cec15beb64c28a90ae664526f331c1a4941e4d6ab98af232028"},
					{Algorithm: "sha256", Value: "b25fcb86f9bfad9a40adf4d344322690e312741556c7b75681bc948380a251e6"},
				},
				Index: "https://test.pypi.org/simple",
				Dependencies: []pkg.PythonPoetryLockDependencyEntry{
					{Name: "docutils", Version: "*"},
					{Name: "msal", Version: ">=0.4.1,<2.0.0"},
					{Name: "natsort", Version: "*"},
					{Name: "packaging", Version: "*"},
					{Name: "portalocker", Version: ">=1.0,<3", Markers: `platform_system != "Windows"`},
					{Name: "portalocker", Version: ">=1.6,<3", Markers: `platform_system == "Windows"`},
					{Name: "six", Version: "*"},
					{Name: "sphinx", Version: "*"},
				},
				Extras: []pkg.PythonPoetryLockExtraEntry{
					{
						Name:         "deploy",
						Dependencies: []string{"bumpversion", "twine", "wheel"},
					},
					{
						Name:         "docs",
						Dependencies: []string{"sphinx", "sphinx-rtd-theme"},
					},
					{
						Name:         "test",
						Dependencies: []string{"pytest", "pytest-cov", "coveralls", "beautifulsoup4", "hypothesis"},
					},
				},
			},
		},
		{
			Name:      "alabaster",
			Version:   "0.7.12",
			PURL:      "pkg:pypi/alabaster@0.7.12",
			Locations: locations,
			Language:  pkg.Python,
			Type:      pkg.PythonPkg,
			Metadata: pkg.PythonPoetryLockEntry{
				Digests: []file.Digest{
					{Algorithm: "sha256", Value: "446438bdcca0e05bd45ea2de1668c1d9b032e1a9154c2c259092d77031ddd359"},
					{Algorithm: "sha256", Value: "a661d72d58e6ea8a57f7a86e37d86716863ee5e92788398526d58b26a4e4dc02"}}, Index: "https://pypi.org/simple",
			},
		},
		{
			Name:      "appnope",
			Version:   "0.1.0",
			PURL:      "pkg:pypi/appnope@0.1.0",
			Locations: locations,
			Language:  pkg.Python,
			Type:      pkg.PythonPkg,
			Metadata: pkg.PythonPoetryLockEntry{
				Digests: []file.Digest{
					{Algorithm: "sha256", Value: "5b26757dc6f79a3b7dc9fab95359328d5747fcb2409d331ea66d0272b90ab2a0"},
					{Algorithm: "sha256", Value: "8b995ffe925347a2138d7ac0fe77155e4311a0ea6d6da4f5128fe4b3cbe5ed71"}}, Index: "https://pypi.org/simple",
			},
		},
		{
			Name:      "asciitree",
			Version:   "0.3.3",
			PURL:      "pkg:pypi/asciitree@0.3.3",
			Locations: locations,
			Language:  pkg.Python,
			Type:      pkg.PythonPkg,
			Metadata: pkg.PythonPoetryLockEntry{
				Digests: []file.Digest{
					{Algorithm: "sha256", Value: "4aa4b9b649f85e3fcb343363d97564aa1fb62e249677f2e18a96765145cc0f6e"}}, Index: "https://pypi.org/simple",
			},
		},
	}

	var expectedRelationships []artifact.Relationship

	poetryLockParser := newPoetryLockParser(DefaultCatalogerConfig())
	pkgtest.TestFileParser(t, fixture, poetryLockParser.parsePoetryLock, expectedPkgs, expectedRelationships)
}

func TestParsePoetryLockWithLicenseEnrichment(t *testing.T) {
	ctx := context.TODO()
	fixture := "testdata/pypi-remote/poetry.lock"
	locations := file.NewLocationSet(file.NewLocation(fixture))
	mux, url, teardown := setupPypiRegistry()
	defer teardown()
	tests := []struct {
		name             string
		fixture          string
		config           CatalogerConfig
		requestHandlers  []handlerPath
		expectedPackages []pkg.Package
	}{
		{
			name:   "search remote licenses returns the expected licenses when search is set to true",
			config: CatalogerConfig{SearchRemoteLicenses: true},
			requestHandlers: []handlerPath{
				{
					path:    "/certifi/2025.10.5/json",
					handler: generateMockPypiRegistryHandler("testdata/pypi-remote/registry_response.json"),
				},
			},
			expectedPackages: []pkg.Package{
				{
					Name:      "certifi",
					Version:   "2025.10.5",
					Locations: locations,
					PURL:      "pkg:pypi/certifi@2025.10.5",
					Licenses:  pkg.NewLicenseSet(pkg.NewLicenseWithContext(ctx, "MPL-2.0")),
					Language:  pkg.Python,
					Type:      pkg.PythonPkg,
					Metadata: pkg.PythonPoetryLockEntry{
						Digests: []file.Digest{
							{Algorithm: "sha256", Value: "0f212c2744a9bb6de0c56639a6f68afe01ecd92d91f14ae897c4fe7bbeeef0de"},
							{Algorithm: "sha256", Value: "47c09d31ccf2acf0be3f701ea53595ee7e0b8fa08801c6624be771df09ae7b43"},
						},
						Index: "https://pypi.org/simple",
					},
				},
			},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			// set up the mock server
			for _, handler := range tc.requestHandlers {
				mux.HandleFunc(handler.path, handler.handler)
			}
			tc.config.PypiBaseURL = url
			poetryLockParser := newPoetryLockParser(tc.config)
			pkgtest.TestFileParser(t, fixture, poetryLockParser.parsePoetryLock, tc.expectedPackages, nil)
		})
	}
}
func Test_corruptPoetryLock(t *testing.T) {
	poetryLockParser := newPoetryLockParser(DefaultCatalogerConfig())
	pkgtest.NewCatalogTester().
		FromFile(t, "testdata/glob-paths/src/poetry.lock").
		WithError().
		TestParser(t, poetryLockParser.parsePoetryLock)
}

func TestPoetryLockDigests(t *testing.T) {
	parser := newPoetryLockParser(DefaultCatalogerConfig())
	assertParserDigests(t, parser.parsePoetryLock, `[[package]]
name = "example"
version = "1.0"
files = [{hash = "SHA-512:c"}, {hash = "sha256:b"}, {hash = "sha-256:a"}, {hash = "SHA256:b"}, {hash = "malformed"}, {hash = "sha256:"}]
`)

}

func TestPoetryLegacyDigests(t *testing.T) {
	parser := newPoetryLockParser(DefaultCatalogerConfig())
	assertParserDigests(t, parser.parsePoetryLock, `[[package]]
name = "example"
version = "1.0"
[metadata.files]
example = [{hash = "SHA-512:c"}, {hash = "sha256:b"}, {hash = "sha-256:a"}, {hash = "SHA256:b"}, {hash = "malformed"}, {hash = "sha256:"}]
`)
}
