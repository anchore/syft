package javascript

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"sort"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.yaml.in/yaml/v3"

	"github.com/anchore/syft/syft/artifact"
	"github.com/anchore/syft/syft/file"
	"github.com/anchore/syft/syft/pkg"
	"github.com/anchore/syft/syft/pkg/cataloger/internal/pkgtest"
)

func TestParsePnpmLock(t *testing.T) {
	var expectedRelationships []artifact.Relationship
	fixture := "testdata/pnpm/pnpm-lock.yaml"

	locationSet := file.NewLocationSet(file.NewLocation(fixture))

	expectedPkgs := []pkg.Package{
		{
			Name:      "nanoid",
			Version:   "3.3.4",
			PURL:      "pkg:npm/nanoid@3.3.4",
			Locations: locationSet,
			Language:  pkg.JavaScript,
			Type:      pkg.NpmPkg,
			Metadata:  pkg.PnpmLockEntry{Resolution: pkg.PnpmLockResolution{}},
		},
		{
			Name:      "picocolors",
			Version:   "1.0.0",
			PURL:      "pkg:npm/picocolors@1.0.0",
			Locations: locationSet,
			Language:  pkg.JavaScript,
			Type:      pkg.NpmPkg,
			Metadata:  pkg.PnpmLockEntry{Resolution: pkg.PnpmLockResolution{}},
		},
		{
			Name:      "source-map-js",
			Version:   "1.0.2",
			PURL:      "pkg:npm/source-map-js@1.0.2",
			Locations: locationSet,
			Language:  pkg.JavaScript,
			Type:      pkg.NpmPkg,
			Metadata:  pkg.PnpmLockEntry{Resolution: pkg.PnpmLockResolution{}},
		},
		{
			Name:      "@bcoe/v8-coverage",
			Version:   "0.2.3",
			PURL:      "pkg:npm/%40bcoe/v8-coverage@0.2.3",
			Locations: locationSet,
			Language:  pkg.JavaScript,
			Type:      pkg.NpmPkg,
			Metadata: pkg.PnpmLockEntry{
				Resolution:   pkg.PnpmLockResolution{Integrity: "sha512-0hYQ8SB4Db5zvZB4axdMHGwEaQjkZzFjQiN9LVYvIFB2nSUHW9tYpxWriPrWDASIxiaXax83REcLxuSdnGPZtw=="},
				Dependencies: map[string]string{},
			},
		},
	}

	adapter := newGenericPnpmLockAdapter(CatalogerConfig{IncludeDevDependencies: true})
	pkgtest.TestFileParser(t, fixture, adapter.parsePnpmLock, expectedPkgs, expectedRelationships)
}

func TestParsePnpmLock_ExcludeDevDependencies(t *testing.T) {
	var expectedRelationships []artifact.Relationship
	fixture := "testdata/pnpm/pnpm-lock.yaml"

	locationSet := file.NewLocationSet(file.NewLocation(fixture))

	expectedPkgs := []pkg.Package{
		{
			Name:      "nanoid",
			Version:   "3.3.4",
			PURL:      "pkg:npm/nanoid@3.3.4",
			Locations: locationSet,
			Language:  pkg.JavaScript,
			Type:      pkg.NpmPkg,
			Metadata:  pkg.PnpmLockEntry{Resolution: pkg.PnpmLockResolution{}},
		},
		{
			Name:      "picocolors",
			Version:   "1.0.0",
			PURL:      "pkg:npm/picocolors@1.0.0",
			Locations: locationSet,
			Language:  pkg.JavaScript,
			Type:      pkg.NpmPkg,
			Metadata:  pkg.PnpmLockEntry{Resolution: pkg.PnpmLockResolution{}},
		},
		{
			Name:      "source-map-js",
			Version:   "1.0.2",
			PURL:      "pkg:npm/source-map-js@1.0.2",
			Locations: locationSet,
			Language:  pkg.JavaScript,
			Type:      pkg.NpmPkg,
			Metadata:  pkg.PnpmLockEntry{Resolution: pkg.PnpmLockResolution{}},
		},
	}

	adapter := newGenericPnpmLockAdapter(CatalogerConfig{IncludeDevDependencies: false})
	pkgtest.TestFileParser(t, fixture, adapter.parsePnpmLock, expectedPkgs, expectedRelationships)
}

func TestParsePnpmV6Lock(t *testing.T) {
	var expectedRelationships []artifact.Relationship
	fixture := "testdata/pnpm-v6/pnpm-lock.yaml"

	locationSet := file.NewLocationSet(file.NewLocation(fixture))

	expectedPkgs := []pkg.Package{
		{
			Name:      "@testing-library/jest-dom",
			Version:   "5.16.5",
			PURL:      "pkg:npm/%40testing-library/jest-dom@5.16.5",
			Locations: locationSet,
			Language:  pkg.JavaScript,
			Type:      pkg.NpmPkg,
			Metadata: pkg.PnpmLockEntry{
				Resolution: pkg.PnpmLockResolution{Integrity: "sha512-N5ixQ2qKpi5OLYfwQmUb/5mSV9LneAcaUfp32pn4yCnpb8r/Yz0pXFPck21dIicKmi+ta5WRAknkZCfA8refMA=="},
				Dependencies: map[string]string{
					"@adobe/css-tools":                 "4.2.0",
					"@babel/runtime":                   "7.21.0",
					"@types/testing-library__jest-dom": "5.14.5",
					"aria-query":                       "5.1.3",
					"chalk":                            "3.0.0",
					"css.escape":                       "1.5.1",
					"dom-accessibility-api":            "0.5.16",
					"lodash":                           "4.17.21",
					"redent":                           "3.0.0",
				}},
		},
		{
			Name:      "@testing-library/react",
			Version:   "13.4.0",
			PURL:      "pkg:npm/%40testing-library/react@13.4.0",
			Locations: locationSet,
			Language:  pkg.JavaScript,
			Type:      pkg.NpmPkg,
			Metadata: pkg.PnpmLockEntry{
				Resolution: pkg.PnpmLockResolution{Integrity: "sha512-sXOGON+WNTh3MLE9rve97ftaZukN3oNf2KjDy7YTx6hcTO2uuLHuCGynMDhFwGw/jYf4OJ2Qk0i4i79qMNNkyw=="},
				Dependencies: map[string]string{
					"@babel/runtime":       "7.21.0",
					"@testing-library/dom": "8.20.0",
					"@types/react-dom":     "18.2.1",
					"react":                "18.2.0",
					"react-dom":            "18.2.0",
				},
			},
		},
		{
			Name:      "@testing-library/user-event",
			Version:   "13.5.0",
			PURL:      "pkg:npm/%40testing-library/user-event@13.5.0",
			Locations: locationSet,
			Language:  pkg.JavaScript,
			Type:      pkg.NpmPkg,
			Metadata: pkg.PnpmLockEntry{
				Resolution: pkg.PnpmLockResolution{Integrity: "sha512-5Kwtbo3Y/NowpkbRuSepbyMFkZmHgD+vPzYB/RJ4oxt5Gj/avFFBYjhw27cqSVPVw/3a67NK1PbiIr9k4Gwmdg=="},
				Dependencies: map[string]string{
					"@babel/runtime":       "7.21.0",
					"@testing-library/dom": "9.2.0",
				},
			},
		},
		{
			Name:      "react",
			Version:   "18.2.0",
			PURL:      "pkg:npm/react@18.2.0",
			Locations: locationSet,
			Language:  pkg.JavaScript,
			Type:      pkg.NpmPkg,
			Metadata: pkg.PnpmLockEntry{
				Resolution: pkg.PnpmLockResolution{Integrity: "sha512-/3IjMdb2L9QbBdWiW5e3P2/npwMBaU9mHCSCUzNln0ZCYbcfTsGbTJrU/kGemdH2IWmB2ioZ+zkxtmq6g09fGQ=="},
				Dependencies: map[string]string{
					"loose-envify": "1.4.0",
				},
			},
		},
		{
			Name:      "react-dom",
			Version:   "18.2.0",
			PURL:      "pkg:npm/react-dom@18.2.0",
			Locations: locationSet,
			Language:  pkg.JavaScript,
			Type:      pkg.NpmPkg,
			Metadata: pkg.PnpmLockEntry{
				Resolution: pkg.PnpmLockResolution{Integrity: "sha512-6IMTriUmvsjHUjNtEDudZfuDQUoWXVxKHhlEGSk81n4YFS+r/Kl99wXiwlVXtPBtJenozv2P+hxDsw9eA7Xo6g=="},
				Dependencies: map[string]string{
					"loose-envify": "1.4.0",
					"react":        "18.2.0",
					"scheduler":    "0.23.0",
				},
			},
		},
		{
			Name:      "web-vitals",
			Version:   "2.1.4",
			PURL:      "pkg:npm/web-vitals@2.1.4",
			Locations: locationSet,
			Language:  pkg.JavaScript,
			Type:      pkg.NpmPkg,
			Metadata: pkg.PnpmLockEntry{
				Resolution:   pkg.PnpmLockResolution{Integrity: "sha512-sVWcwhU5mX6crfI5Vd2dC4qchyTqxV8URinzt25XqVh+bHEPGH4C3NPrNionCP7Obx59wrYEbNlw4Z8sjALzZg=="},
				Dependencies: map[string]string{},
			},
		},
		{
			Name:      "@babel/core",
			Version:   "7.21.4",
			PURL:      "pkg:npm/%40babel/core@7.21.4",
			Locations: locationSet,
			Language:  pkg.JavaScript,
			Type:      pkg.NpmPkg,
			Metadata: pkg.PnpmLockEntry{
				Resolution: pkg.PnpmLockResolution{Integrity: "sha512-qt/YV149Jman/6AfmlxJ04LMIu8bMoyl3RB91yTFrxQmgbrSvQMy7cI8Q62FHx1t8wJ8B5fu0UDoLwHAhUo1QA=="},
				Dependencies: map[string]string{
					"@ampproject/remapping":             "2.2.1",
					"@babel/code-frame":                 "7.21.4",
					"@babel/generator":                  "7.21.4",
					"@babel/helper-compilation-targets": "7.21.4",
					"@babel/helper-module-transforms":   "7.21.2",
					"@babel/helpers":                    "7.21.0",
					"@babel/parser":                     "7.21.4",
					"@babel/template":                   "7.20.7",
					"@babel/traverse":                   "7.21.4",
					"@babel/types":                      "7.21.4",
					"convert-source-map":                "1.9.0",
					"debug":                             "4.3.4",
					"gensync":                           "1.0.0-beta.2",
					"json5":                             "2.2.3",
					"semver":                            "6.3.0",
				},
			},
		},
		{
			Name:      "@types/eslint",
			Version:   "8.37.0",
			PURL:      "pkg:npm/%40types/eslint@8.37.0",
			Locations: locationSet,
			Language:  pkg.JavaScript,
			Type:      pkg.NpmPkg,
			Metadata: pkg.PnpmLockEntry{
				Resolution: pkg.PnpmLockResolution{Integrity: "sha512-Piet7dG2JBuDIfohBngQ3rCt7MgO9xCO4xIMKxBThCq5PNRB91IjlJ10eJVwfoNtvTErmxLzwBZ7rHZtbOMmFQ=="},
				Dependencies: map[string]string{
					"@types/estree":      "1.0.1",
					"@types/json-schema": "7.0.11",
				},
			},
		},
		{
			Name:      "read-cache",
			Version:   "1.0.0",
			PURL:      "pkg:npm/read-cache@1.0.0",
			Locations: locationSet,
			Language:  pkg.JavaScript,
			Type:      pkg.NpmPkg,
			Metadata: pkg.PnpmLockEntry{
				Resolution: pkg.PnpmLockResolution{Integrity: "sha512-Owdv/Ft7IjOgm/i0xvNDZ1LrRANRfew4b2prF3OWMQLxLfu3bS8FVhCsrSCMK4lR56Y9ya+AThoTpDCTxCmpRA=="},
				Dependencies: map[string]string{
					"pify": "2.3.0",
				},
			},
		},
		{
			Name:      "schema-utils",
			Version:   "3.1.2",
			PURL:      "pkg:npm/schema-utils@3.1.2",
			Locations: locationSet,
			Language:  pkg.JavaScript,
			Type:      pkg.NpmPkg,
			Metadata: pkg.PnpmLockEntry{
				Resolution: pkg.PnpmLockResolution{Integrity: "sha512-pvjEHOgWc9OWA/f/DE3ohBWTD6EleVLf7iFUkoSwAxttdBhB9QUebQgxER2kWueOvRJXPHNnyrvvh9eZINB8Eg=="},
				Dependencies: map[string]string{
					"@types/json-schema": "7.0.11",
					"ajv":                "6.12.6",
					"ajv-keywords":       "3.5.2",
				},
			},
		},
	}
	expectedRelationships = []artifact.Relationship{
		{
			From: expectedPkgs[3],
			To:   expectedPkgs[1],
			Type: artifact.DependencyOfRelationship,
		},
		{
			From: expectedPkgs[3],
			To:   expectedPkgs[4],
			Type: artifact.DependencyOfRelationship,
		},
		{
			From: expectedPkgs[4],
			To:   expectedPkgs[1],
			Type: artifact.DependencyOfRelationship,
		},
	}
	adapter := newGenericPnpmLockAdapter(CatalogerConfig{})
	pkgtest.TestFileParser(t, fixture, adapter.parsePnpmLock, expectedPkgs, expectedRelationships)
}

func TestParsePnpmLockV5PeerSuffix(t *testing.T) {
	// pnpm v5 lockfiles encode resolved peer dependencies as an underscore-delimited
	// suffix of the dependency path, either readable (e.g. "5.3.2_acorn@8.8.0") or
	// hashed (e.g. "4.10.0_fzn43tb6bdtdxy2s3aqevve2su"). The suffix must be stripped
	// from reported versions, just like the parenthesized form in v6+ lockfiles.
	fixture := "testdata/pnpm-v5-peer-suffix/pnpm-lock.yaml"

	locationSet := file.NewLocationSet(file.NewLocation(fixture))

	expectedPkgs := []pkg.Package{
		{
			Name:      "acorn",
			Version:   "8.8.0",
			PURL:      "pkg:npm/acorn@8.8.0",
			Locations: locationSet,
			Language:  pkg.JavaScript,
			Type:      pkg.NpmPkg,
			Metadata: pkg.PnpmLockEntry{
				Resolution:   pkg.PnpmLockResolution{Integrity: "sha512-QOxyigPVrpZ2GXT+PFyZTl6TtOFc5egxHIP9IlQ+RbupQuX4RkT/Bee4/kQuC02Xkzg84JcT7oLYtDIQxp+v7w=="},
				Dependencies: map[string]string{},
			},
		},
		{
			Name:      "acorn-jsx",
			Version:   "5.3.2",
			PURL:      "pkg:npm/acorn-jsx@5.3.2",
			Locations: locationSet,
			Language:  pkg.JavaScript,
			Type:      pkg.NpmPkg,
			Metadata: pkg.PnpmLockEntry{
				Resolution: pkg.PnpmLockResolution{Integrity: "sha512-rq9s+JNhf0IChjtDXxllJ7g41oZk5SlXtp0LHwyA5cejwn7vKmKp4pPri6YEePv2PU65sAsegbXtIinmDFDXgQ=="},
				Dependencies: map[string]string{
					"acorn": "8.8.0",
				},
			},
		},
		{
			Name:      "webpack-cli",
			Version:   "4.10.0",
			PURL:      "pkg:npm/webpack-cli@4.10.0",
			Locations: locationSet,
			Language:  pkg.JavaScript,
			Type:      pkg.NpmPkg,
			Metadata: pkg.PnpmLockEntry{
				Resolution:   pkg.PnpmLockResolution{Integrity: "sha512-NLhDfH/h4O6UOy+0LSso42xvYypClINuMNBVVzX4vX98TmTaTUxwRbXdhucbFMd2qLaCTcLq/PdYrvi8onw90w=="},
				Dependencies: map[string]string{},
			},
		},
	}
	expectedRelationships := []artifact.Relationship{
		{
			From: expectedPkgs[0],
			To:   expectedPkgs[1],
			Type: artifact.DependencyOfRelationship,
		},
	}
	adapter := newGenericPnpmLockAdapter(CatalogerConfig{})
	pkgtest.TestFileParser(t, fixture, adapter.parsePnpmLock, expectedPkgs, expectedRelationships)
}

func TestParsePnpmLockV9(t *testing.T) {
	var expectedRelationships []artifact.Relationship
	fixture := "testdata/pnpm-v9/pnpm-lock.yaml"
	locationSet := file.NewLocationSet(file.NewLocation(fixture))

	expected := []pkg.Package{
		{
			Name:      "@babel/core",
			Version:   "7.24.7",
			PURL:      "pkg:npm/%40babel/core@7.24.7",
			Locations: locationSet,
			Language:  pkg.JavaScript,
			Type:      pkg.NpmPkg,
			Metadata:  pkg.PnpmLockEntry{Resolution: pkg.PnpmLockResolution{Integrity: "sha512-4RjkiFFI42+268iBv2nC+iMLTJGQW3u9P7YvA3x/6MDrJ9IYZ8I/xx5a2GIhY5gBTOcI4iC5S5in2fGjE+P4Yw=="}},
		},
		{
			Name:      "@babel/helper-plugin-utils",
			Version:   "7.24.7",
			PURL:      "pkg:npm/%40babel/helper-plugin-utils@7.24.7",
			Locations: locationSet,
			Language:  pkg.JavaScript,
			Type:      pkg.NpmPkg,
			Metadata:  pkg.PnpmLockEntry{Resolution: pkg.PnpmLockResolution{Integrity: "sha512-8A2+zKm53/3w4rwbX11FMW/yFS6c5Vam02P/dw01aK6KbwkKqBaIt3eEATiKtn9I2uS1itk8/aZ2yZ/kURee4Q=="}},
		},
		{
			Name:      "is-positive",
			Version:   "3.1.0",
			PURL:      "pkg:npm/is-positive@3.1.0",
			Locations: locationSet,
			Language:  pkg.JavaScript,
			Type:      pkg.NpmPkg,
			Metadata:  pkg.PnpmLockEntry{Resolution: pkg.PnpmLockResolution{Integrity: "sha512-9ffLCf_f5sopimAhg2g91a7b9Rw5A1aA9eI6S391S3VEzYw99I3iKjcZGxLp25s0cRxNBV5aL2mhn7421SSlA=="}},
		},
		{
			Name:      "rollup",
			Version:   "4.18.0",
			PURL:      "pkg:npm/rollup@4.18.0",
			Locations: locationSet,
			Language:  pkg.JavaScript,
			Type:      pkg.NpmPkg,
			Metadata:  pkg.PnpmLockEntry{Resolution: pkg.PnpmLockResolution{Integrity: "sha512-QpQY2Q5i0y0Q3RoAvoChE/R5iN2k05N//bNvQbC2XvRjHFT1qWJ2r3n1bNqE+gGRJaeuQf0BxE42D7CyuLh3ZQ=="}},
		},
	}
	adapter := newGenericPnpmLockAdapter(CatalogerConfig{})
	// TODO: no relationships are under test
	pkgtest.TestFileParser(t, fixture, adapter.parsePnpmLock, expected, expectedRelationships)
}

func TestParsePnpmLockV9WithDependencies(t *testing.T) {
	adapter := newGenericPnpmLockAdapter(CatalogerConfig{})
	fixture := "testdata/pnpm-v9-snapshots/pnpm-lock.yaml"
	locationSet := file.NewLocationSet(file.NewLocation(fixture))
	expectedPkgs := []pkg.Package{
		{
			Name:      "cross-spawn",
			Version:   "7.0.6",
			PURL:      "pkg:npm/cross-spawn@7.0.6",
			Locations: locationSet,
			Language:  pkg.JavaScript,
			Type:      pkg.NpmPkg,
			Metadata: pkg.PnpmLockEntry{
				Resolution: pkg.PnpmLockResolution{Integrity: "sha512-uV2QOWP2nWzsy2aMp8aRibhi9dlzF5Hgh5SHaB9OiTGEyDTiJJyx0uy51QXdyWbtAHNua4XJzUKca3OzKUd3vA=="},
				Dependencies: map[string]string{
					"path-key":        "3.1.1",
					"shebang-command": "2.0.0",
					"which":           "2.0.2",
				},
			},
		},
		{
			Name:      "isexe",
			Version:   "2.0.0",
			PURL:      "pkg:npm/isexe@2.0.0",
			Locations: locationSet,
			Language:  pkg.JavaScript,
			Type:      pkg.NpmPkg,
			Metadata: pkg.PnpmLockEntry{Resolution: pkg.PnpmLockResolution{Integrity: "sha512-RHxMLp9lnKHGHRng9QFhRCMbYAcVpn69smSGcq3f36xjgVVWThj4qqLbTLlq7Ssj8B+fIQ1EuCEGI2lKsyQeIw=="},
				Dependencies: map[string]string{},
			},
		},
		{
			Name:      "path-key",
			Version:   "3.1.1",
			PURL:      "pkg:npm/path-key@3.1.1",
			Locations: locationSet,
			Language:  pkg.JavaScript,
			Type:      pkg.NpmPkg,
			Metadata: pkg.PnpmLockEntry{Resolution: pkg.PnpmLockResolution{Integrity: "sha512-ojmeN0qd+y0jszEtoY48r0Peq5dwMEkIlCOu6Q5f41lfkswXuKtYrhgoTpLnyIcHm24Uhqx+5Tqm2InSwLhE6Q=="},
				Dependencies: map[string]string{},
			},
		},
		{
			Name:      "shebang-command",
			Version:   "2.0.0",
			PURL:      "pkg:npm/shebang-command@2.0.0",
			Locations: locationSet,
			Language:  pkg.JavaScript,
			Type:      pkg.NpmPkg,
			Metadata: pkg.PnpmLockEntry{Resolution: pkg.PnpmLockResolution{Integrity: "sha512-kHxr2zZpYtdmrN1qDjrrX/Z1rR1kG8Dx+gkpK1G4eXmvXswmcE1hTWBWYUzlraYw1/yZp6YuDY77YtvbN0dmDA=="},
				Dependencies: map[string]string{
					"shebang-regex": "3.0.0",
				},
			},
		},
		{
			Name:      "shebang-regex",
			Version:   "3.0.0",
			PURL:      "pkg:npm/shebang-regex@3.0.0",
			Locations: locationSet,
			Language:  pkg.JavaScript,
			Type:      pkg.NpmPkg,
			Metadata: pkg.PnpmLockEntry{Resolution: pkg.PnpmLockResolution{Integrity: "sha512-7++dFhtcx3353uBaq8DDR4NuxBetBzC7ZQOhmTQInHEd6bSrXdiEyzCvG07Z44UYdLShWUyXt5M/yhz8ekcb1A=="},
				Dependencies: map[string]string{},
			},
		},
		{
			Name:      "which",
			Version:   "2.0.2",
			PURL:      "pkg:npm/which@2.0.2",
			Locations: locationSet,
			Language:  pkg.JavaScript,
			Type:      pkg.NpmPkg,
			Metadata: pkg.PnpmLockEntry{Resolution: pkg.PnpmLockResolution{Integrity: "sha512-BLI3Tl1TW3Pvl70l3yq3Y64i+awpwXqsGBYWkkqMtnbXgrMD+yj7rhW0kuEDxzJaYXGjEW5ogapKNMEKNMjibA=="},
				Dependencies: map[string]string{
					"isexe": "2.0.0",
				},
			},
		},
	}
	expectedRelationships := []artifact.Relationship{
		{
			From: expectedPkgs[1],
			To:   expectedPkgs[5],
			Type: artifact.DependencyOfRelationship,
		},
		{
			From: expectedPkgs[2],
			To:   expectedPkgs[0],
			Type: artifact.DependencyOfRelationship,
		},
		{
			From: expectedPkgs[3],
			To:   expectedPkgs[0],
			Type: artifact.DependencyOfRelationship,
		},
		{
			From: expectedPkgs[4],
			To:   expectedPkgs[3],
			Type: artifact.DependencyOfRelationship,
		},
		{
			From: expectedPkgs[5],
			To:   expectedPkgs[0],
			Type: artifact.DependencyOfRelationship,
		},
	}
	pkgtest.TestFileParser(t, fixture, adapter.parsePnpmLock, expectedPkgs, expectedRelationships)
}

func TestSearchPnpmForLicenses(t *testing.T) {
	ctx := context.TODO()
	fixture := "testdata/pnpm-remote/pnpm-lock.yaml"
	locations := file.NewLocationSet(file.NewLocation(fixture))
	mux, url, teardown := setupNpmRegistry()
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
					// https://registry.npmjs.org/nanoid/3.3.4
					path:    "/nanoid/3.3.4",
					handler: generateMockNpmRegistryHandler("testdata/pnpm-remote/registry_response.json"),
				},
			},
			expectedPackages: []pkg.Package{
				{
					Name:      "nanoid",
					Version:   "3.3.4",
					Locations: locations,
					PURL:      "pkg:npm/nanoid@3.3.4",
					Licenses:  pkg.NewLicenseSet(pkg.NewLicenseWithContext(ctx, "MIT")),
					Language:  pkg.JavaScript,
					Type:      pkg.NpmPkg,
					Metadata: pkg.PnpmLockEntry{
						Resolution:   pkg.PnpmLockResolution{Integrity: "sha512-MqBkQh/OHTS2egovRtLk45wEyNXwF+cokD+1YPf9u5VfJiRdAiRwB2froX5Co9Rh20xs4siNPm8naNotSD6RBw=="},
						Dependencies: map[string]string{},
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
			tc.config.NPMBaseURL = url
			adapter := newGenericPnpmLockAdapter(tc.config)
			pkgtest.TestFileParser(t, fixture, adapter.parsePnpmLock, tc.expectedPackages, nil)
		})
	}
}
func Test_corruptPnpmLock(t *testing.T) {
	adapter := newGenericPnpmLockAdapter(CatalogerConfig{})
	pkgtest.NewCatalogTester().
		FromFile(t, "testdata/corrupt/pnpm-lock.yaml").
		WithError().
		TestParser(t, adapter.parsePnpmLock)
}

// yamlDocument decodes a single YAML document for the parsers, which take the node the
// lockfile stream decoder hands them rather than raw bytes.
func yamlDocument(t *testing.T, data string) *yaml.Node {
	t.Helper()
	var doc yaml.Node
	require.NoError(t, yaml.Unmarshal([]byte(data), &doc))
	return &doc
}

func TestParsePnpmLock_DeterministicWithCollidingPeerDeps(t *testing.T) {
	// this test verifies that when multiple lockfile keys collapse to the same
	// package key after peer-dep stripping (e.g., pkg@1.0.0(peer-a@1) and
	// pkg@1.0.0(peer-b@2) both become pkg@1.0.0), the output is deterministic.
	// Since we iterate in sorted key order and later keys overwrite earlier ones,
	// the last key lexicographically wins.

	// v9 lockfile with two entries that collapse to the same key
	lockfileV9 := `
lockfileVersion: '9.0'
packages:
  some-pkg@1.0.0(peer-b@2.0.0):
    resolution: {integrity: sha512-BBB}
  some-pkg@1.0.0(peer-a@1.0.0):
    resolution: {integrity: sha512-AAA}
snapshots:
  some-pkg@1.0.0(peer-b@2.0.0): {}
  some-pkg@1.0.0(peer-a@1.0.0): {}
`

	// run multiple times to catch nondeterminism
	for range 10 {
		parser := &pnpmV9LockYaml{}
		pkgs, err := parser.Parse(9.0, yamlDocument(t, lockfileV9))
		require.NoError(t, err)
		require.Len(t, pkgs, 1, "expected exactly one package after key collision")

		// sorted order: peer-a (AAA) then peer-b (BBB), so BBB overwrites AAA
		assert.Equal(t, "some-pkg", pkgs[0].Name)
		assert.Equal(t, "1.0.0", pkgs[0].Version)
		assert.Equal(t, "sha512-BBB", pkgs[0].Integrity, "expected last lexicographic key to win")
	}

	// v6 lockfile with two entries that collapse to the same key
	lockfileV6 := `
lockfileVersion: '6.0'
packages:
  /some-pkg@1.0.0(peer-b@2.0.0):
    resolution: {integrity: sha512-BBB}
  /some-pkg@1.0.0(peer-a@1.0.0):
    resolution: {integrity: sha512-AAA}
`

	for range 10 {
		parser := &pnpmV6LockYaml{}
		pkgs, err := parser.Parse(6.0, yamlDocument(t, lockfileV6))
		require.NoError(t, err)
		require.Len(t, pkgs, 1, "expected exactly one package after key collision")

		assert.Equal(t, "some-pkg", pkgs[0].Name)
		assert.Equal(t, "1.0.0", pkgs[0].Version)
		assert.Equal(t, "sha512-BBB", pkgs[0].Integrity, "expected last lexicographic key to win")
	}

	// v5 lockfile with two entries that collapse to the same key (underscore peer-dep suffixes)
	lockfileV5 := `
lockfileVersion: 5.4
packages:
  /some-pkg/1.0.0_peer-b@2.0.0:
    resolution: {integrity: sha512-BBB}
  /some-pkg/1.0.0_peer-a@1.0.0:
    resolution: {integrity: sha512-AAA}
`

	for range 10 {
		parser := &pnpmV6LockYaml{}
		pkgs, err := parser.Parse(5.4, yamlDocument(t, lockfileV5))
		require.NoError(t, err)
		require.Len(t, pkgs, 1, "expected exactly one package after key collision")

		assert.Equal(t, "some-pkg", pkgs[0].Name)
		assert.Equal(t, "1.0.0", pkgs[0].Version)
		assert.Equal(t, "sha512-BBB", pkgs[0].Integrity, "expected last lexicographic key to win")
	}
}

func generateMockNpmRegistryHandler(responseFixture string) func(w http.ResponseWriter, r *http.Request) {
	return func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		// Copy the file's content to the response writer
		file, err := os.Open(responseFixture)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		defer file.Close()

		_, err = io.Copy(w, file)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
	}
}

// setup sets up a test HTTP server for mocking requests to a particular registry.
// The returned url is injected into the Config so the client uses the test server.
// Tests should register handlers on mux to simulate the expected request/response structure
func setupNpmRegistry() (mux *http.ServeMux, serverURL string, teardown func()) {
	// mux is the HTTP request multiplexer used with the test server.
	mux = http.NewServeMux()

	// We want to ensure that tests catch mistakes where the endpoint URL is
	// specified as absolute rather than relative. It only makes a difference
	// when there's a non-empty base URL path. So, use that. See issue #752.
	apiHandler := http.NewServeMux()
	apiHandler.Handle("/", mux)
	// server is a test HTTP server used to provide mock API responses.
	server := httptest.NewServer(apiHandler)

	return mux, server.URL, server.Close
}

// covers a real two-document lockfile end to end; parsePnpmLock explains why every
// document is cataloged
func TestParsePnpmLock_MultiDocument(t *testing.T) {
	var expectedRelationships []artifact.Relationship
	fixture := "testdata/pnpm-multi-doc/pnpm-lock.yaml"

	locationSet := file.NewLocationSet(file.NewLocation(fixture))

	expectedPkgs := []pkg.Package{
		{
			Name:      "@pnpm/exe.linux-x64",
			Version:   "12.0.0-rc.3",
			PURL:      "pkg:npm/%40pnpm/exe.linux-x64@12.0.0-rc.3",
			Locations: locationSet,
			Language:  pkg.JavaScript,
			Type:      pkg.NpmPkg,
			Metadata: pkg.PnpmLockEntry{
				Resolution:   pkg.PnpmLockResolution{Integrity: "sha512-/6xWaYfp6MEaJF+7AZIfCMp/fZX2jZlTLh2KVBEH0QOWk1ktaBlKNIJEgT4m6mieOLhNYMzCfLJImMbJDK1IwA=="},
				Dependencies: map[string]string{},
			},
		},
		{
			// The project's actual dependency, which lives in the second document.
			Name:      "minimist",
			Version:   "1.2.0",
			PURL:      "pkg:npm/minimist@1.2.0",
			Locations: locationSet,
			Language:  pkg.JavaScript,
			Type:      pkg.NpmPkg,
			Metadata: pkg.PnpmLockEntry{
				Resolution:   pkg.PnpmLockResolution{Integrity: "sha512-7Wl+Jz+IGWuSdgsQEJ4JunV0si/iMhg42MnQQG6h1R6TNeVenp4U9x5CC5v/gYqz/fENLQITAWXidNtVL0NNbw=="},
				Dependencies: map[string]string{},
			},
		},
		{
			Name:      "pnpm",
			Version:   "12.0.0-rc.3",
			PURL:      "pkg:npm/pnpm@12.0.0-rc.3",
			Locations: locationSet,
			Language:  pkg.JavaScript,
			Type:      pkg.NpmPkg,
			Metadata: pkg.PnpmLockEntry{
				Resolution:   pkg.PnpmLockResolution{Integrity: "sha512-JZ9fDGH+WLdRdTEikN3UxeZe6bpDY7dYwV0RX0+OrJ927vc72XbId4IJXeT++ebNFA9cF3IQ1swiXHEd/Maq0Q=="},
				Dependencies: map[string]string{},
			},
		},
	}

	adapter := newGenericPnpmLockAdapter(CatalogerConfig{IncludeDevDependencies: true})
	pkgtest.TestFileParser(t, fixture, adapter.parsePnpmLock, expectedPkgs, expectedRelationships)
}

// pnpmDoc renders a minimal v9 lockfile document holding a single package.
func pnpmDoc(version, name, ver, integrity string) string {
	doc := ""
	if version != "" {
		doc += "lockfileVersion: '" + version + "'\n"
	}
	return doc + "packages:\n  " + name + "@" + ver + ":\n    resolution: {integrity: " + integrity + "}\nsnapshots:\n  " + name + "@" + ver + ": {}\n"
}

func TestParsePnpmLock_MultiDocumentStream(t *testing.T) {
	project := pnpmDoc("9.0", "minimist", "1.2.0", "sha512-AAA")

	tests := []struct {
		name     string
		lockfile string
		wantPkgs []string
		wantErr  bool
	}{
		{
			// a stream may open with a separator, which decodes to a null document; it must
			// not take down the documents that follow it
			name:     "leading comment-only document is skipped",
			lockfile: "---\n# generated by pnpm\n---\n" + project,
			wantPkgs: []string{"minimist@1.2.0"},
		},
		{
			name:     "trailing separator is skipped",
			lockfile: project + "---\n",
			wantPkgs: []string{"minimist@1.2.0"},
		},
		{
			// documents after the first inherit the established lockfileVersion rather than
			// being dropped for omitting one
			name:     "later document inherits lockfileVersion",
			lockfile: project + "---\n" + pnpmDoc("", "left-pad", "1.0.0", "sha512-BBB"),
			wantPkgs: []string{"left-pad@1.0.0", "minimist@1.2.0"},
		},
		{
			// a broken document is reported, but the documents that already parsed are kept
			name:     "corrupt later document keeps earlier packages",
			lockfile: project + "---\nlockfileVersion: '9.0'\npackages:\n  bad@: {oops\n",
			wantPkgs: []string{"minimist@1.2.0"},
			wantErr:  true,
		},
		{
			name:     "single document is unchanged",
			lockfile: project,
			wantPkgs: []string{"minimist@1.2.0"},
		},
		{
			name:     "empty file yields no packages",
			lockfile: "",
			wantErr:  true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			adapter := newGenericPnpmLockAdapter(CatalogerConfig{IncludeDevDependencies: true})
			pkgs, _, err := adapter.parsePnpmLock(context.Background(), nil, nil, file.LocationReadCloser{
				Location:   file.NewLocation("pnpm-lock.yaml"),
				ReadCloser: io.NopCloser(strings.NewReader(tt.lockfile)),
			})
			if tt.wantErr {
				require.Error(t, err)
			} else {
				require.NoError(t, err)
			}

			var got []string
			for _, p := range pkgs {
				got = append(got, p.Name+"@"+p.Version)
			}
			sort.Strings(got)
			assert.Equal(t, tt.wantPkgs, got)
		})
	}
}

func Test_mergePnpmPackages(t *testing.T) {
	// the whole stream shares one collision rule, the same one used within a document:
	// the last entry to appear wins
	first := pnpmPackage{Name: "a", Version: "1.0.0", Integrity: "sha512-AAA", Dev: true, Dependencies: map[string]string{"b": "2.0.0"}}
	second := pnpmPackage{Name: "a", Version: "1.0.0", Integrity: "sha512-BBB"}

	tests := []struct {
		name string
		docs [][]pnpmPackage
		want []pnpmPackage
	}{
		{
			name: "disjoint documents are unioned",
			docs: [][]pnpmPackage{{first}, {{Name: "c", Version: "3.0.0"}}},
			want: []pnpmPackage{first, {Name: "c", Version: "3.0.0"}},
		},
		{
			name: "later document wins on a colliding name@version",
			docs: [][]pnpmPackage{{first}, {second}},
			want: []pnpmPackage{second},
		},
		{
			name: "same package in one document only",
			docs: [][]pnpmPackage{{first}},
			want: []pnpmPackage{first},
		},
		{
			name: "non-dev earlier document is not downgraded to dev by a later document",
			docs: [][]pnpmPackage{
				{{Name: "a", Version: "1.0.0", Integrity: "sha512-AAA", Dev: false}},
				{{Name: "a", Version: "1.0.0", Integrity: "sha512-BBB", Dev: true}},
			},
			want: []pnpmPackage{{Name: "a", Version: "1.0.0", Integrity: "sha512-BBB", Dev: false}},
		},
		{
			name: "dev-only across all documents stays dev-only",
			docs: [][]pnpmPackage{
				{{Name: "a", Version: "1.0.0", Integrity: "sha512-AAA", Dev: true}},
				{{Name: "a", Version: "1.0.0", Integrity: "sha512-BBB", Dev: true}},
			},
			want: []pnpmPackage{{Name: "a", Version: "1.0.0", Integrity: "sha512-BBB", Dev: true}},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := make(map[string]pnpmPackage)
			for i, doc := range tt.docs {
				mergePnpmPackages(got, doc, i)
			}
			assert.Equal(t, tt.want, toSortedSlice(got))
		})
	}
}

func Test_pnpmDocumentVersion(t *testing.T) {
	tests := []struct {
		name        string
		doc         string
		established float64
		want        float64
		wantErr     bool
	}{
		{name: "reads its own version", doc: "lockfileVersion: '9.0'\n", want: 9.0},
		{name: "inherits when omitted", doc: "packages: {}\n", established: 9.0, want: 9.0},
		{name: "own version beats the established one", doc: "lockfileVersion: '6.0'\n", established: 9.0, want: 6.0},
		{name: "first document must carry a version", doc: "packages: {}\n", wantErr: true},
		{name: "first document must carry a usable version", doc: "lockfileVersion: 'nope'\n", wantErr: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := pnpmDocumentVersion(yamlDocument(t, tt.doc), tt.established)
			if tt.wantErr {
				require.Error(t, err)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tt.want, got)
		})
	}
}

func TestParsePnpmV9_ExcludeDevDependencies(t *testing.T) {
	tests := []struct {
		name            string
		lockfile        string
		wantExcludeDev  []string
		wantIncludeDev  []string
		wantEmptyOnExcl bool
	}{
		{
			name: "direct and transitive dev dependencies including snapshot optionalDependencies",
			lockfile: `lockfileVersion: '9.0'
importers:
  .:
    dependencies:
      yaml:
        specifier: ^2.7.1
        version: 2.8.3
    devDependencies:
      husky:
        specifier: ^9.1.7
        version: 9.1.7
      esbuild:
        specifier: ^0.20.0
        version: 0.20.0
packages:
  '@esbuild/linux-x64@0.20.0':
    resolution: {integrity: sha512-esbuild-bin}
  esbuild@0.20.0:
    resolution: {integrity: sha512-esbuild}
  husky@9.1.7:
    resolution: {integrity: sha512-husky}
  husky-helper@1.0.0:
    resolution: {integrity: sha512-helper}
  yaml@2.8.3:
    resolution: {integrity: sha512-yaml}
snapshots:
  '@esbuild/linux-x64@0.20.0':
    optional: true
  esbuild@0.20.0:
    optionalDependencies:
      '@esbuild/linux-x64': 0.20.0
  husky@9.1.7:
    dependencies:
      husky-helper: 1.0.0
  husky-helper@1.0.0: {}
  yaml@2.8.3: {}
`,
			wantExcludeDev: []string{"yaml@2.8.3"},
			wantIncludeDev: []string{
				"@esbuild/linux-x64@0.20.0",
				"esbuild@0.20.0",
				"husky-helper@1.0.0",
				"husky@9.1.7",
				"yaml@2.8.3",
			},
		},
		{
			name: "shared dependency kept while version-specific dev copy is excluded",
			lockfile: `lockfileVersion: '9.0'
importers:
  .:
    dependencies:
      app-dep:
        specifier: ^1.0.0
        version: 1.0.0
    devDependencies:
      test-runner:
        specifier: ^1.0.0
        version: 1.0.0
packages:
  app-dep@1.0.0:
    resolution: {integrity: sha512-app}
  lodash@4.17.15:
    resolution: {integrity: sha512-lodash-old}
  lodash@4.17.21:
    resolution: {integrity: sha512-lodash-new}
  shared-util@1.0.0:
    resolution: {integrity: sha512-shared}
  test-runner@1.0.0:
    resolution: {integrity: sha512-test}
snapshots:
  app-dep@1.0.0:
    dependencies:
      lodash: 4.17.21
      shared-util: 1.0.0
  lodash@4.17.15: {}
  lodash@4.17.21: {}
  shared-util@1.0.0: {}
  test-runner@1.0.0:
    dependencies:
      lodash: 4.17.15
      shared-util: 1.0.0
`,
			wantExcludeDev: []string{"app-dep@1.0.0", "lodash@4.17.21", "shared-util@1.0.0"},
			wantIncludeDev: []string{
				"app-dep@1.0.0",
				"lodash@4.17.15",
				"lodash@4.17.21",
				"shared-util@1.0.0",
				"test-runner@1.0.0",
			},
		},
		{
			name: "peer-suffixed snapshots isolate prod and dev transitive branches",
			lockfile: `lockfileVersion: '9.0'
importers:
  .:
    dependencies:
      prod-parent:
        specifier: ^1.0.0
        version: 1.0.0
    devDependencies:
      dev-parent:
        specifier: ^1.0.0
        version: 1.0.0
packages:
  dev-parent@1.0.0:
    resolution: {integrity: sha512-dp}
  dev-peer-only@1.0.0:
    resolution: {integrity: sha512-dpo}
  dev-peer@1.0.0:
    resolution: {integrity: sha512-dpeer}
  prod-parent@1.0.0:
    resolution: {integrity: sha512-pp}
  prod-peer@1.0.0:
    resolution: {integrity: sha512-ppeer}
  shared@2.0.0:
    resolution: {integrity: sha512-shared}
snapshots:
  dev-parent@1.0.0:
    dependencies:
      dev-peer: 1.0.0
      shared: 2.0.0(dev-peer@1.0.0)
  dev-peer-only@1.0.0: {}
  dev-peer@1.0.0: {}
  prod-parent@1.0.0:
    dependencies:
      prod-peer: 1.0.0
      shared: 2.0.0(prod-peer@1.0.0)
  prod-peer@1.0.0: {}
  shared@2.0.0(dev-peer@1.0.0):
    dependencies:
      dev-peer: 1.0.0
      dev-peer-only: 1.0.0
  shared@2.0.0(prod-peer@1.0.0):
    dependencies:
      prod-peer: 1.0.0
`,
			wantExcludeDev: []string{"prod-parent@1.0.0", "prod-peer@1.0.0", "shared@2.0.0"},
			wantIncludeDev: []string{
				"dev-parent@1.0.0",
				"dev-peer-only@1.0.0",
				"dev-peer@1.0.0",
				"prod-parent@1.0.0",
				"prod-peer@1.0.0",
				"shared@2.0.0",
			},
		},
		{
			name: "monorepo workspaces with link dependencies and empty importer",
			lockfile: `lockfileVersion: '9.0'
importers:
  .:
    devDependencies:
      eslint:
        specifier: ^9.0.0
        version: 9.0.0
  packages/app:
    dependencies:
      express:
        specifier: ^4.18.0
        version: 4.18.0
      internal-lib:
        specifier: workspace:*
        version: link:../lib
    optionalDependencies:
      fsevents:
        specifier: ^2.3.3
        version: 2.3.3
    devDependencies:
      vitest:
        specifier: ^2.0.0
        version: 2.0.0
      fsevents:
        specifier: ^2.3.3
        version: 2.3.3
  packages/lib:
    dependencies:
      zod:
        specifier: ^3.23.0
        version: 3.23.0
    devDependencies:
      typescript:
        specifier: ^5.0.0
        version: 5.0.0
  packages/docs: {}
packages:
  eslint@9.0.0:
    resolution: {integrity: sha512-eslint}
  express@4.18.0:
    resolution: {integrity: sha512-express}
  fsevents@2.3.3:
    resolution: {integrity: sha512-fsevents}
  typescript@5.0.0:
    resolution: {integrity: sha512-ts}
  vitest@2.0.0:
    resolution: {integrity: sha512-vitest}
  zod@3.23.0:
    resolution: {integrity: sha512-zod}
snapshots:
  eslint@9.0.0: {}
  express@4.18.0: {}
  fsevents@2.3.3: {}
  typescript@5.0.0: {}
  vitest@2.0.0: {}
  zod@3.23.0: {}
`,
			wantExcludeDev: []string{"express@4.18.0", "fsevents@2.3.3", "zod@3.23.0"},
			wantIncludeDev: []string{
				"eslint@9.0.0",
				"express@4.18.0",
				"fsevents@2.3.3",
				"typescript@5.0.0",
				"vitest@2.0.0",
				"zod@3.23.0",
			},
		},
		{
			name: "aliased dependencies in importers and snapshots",
			lockfile: `lockfileVersion: '9.0'
importers:
  .:
    dependencies:
      prod-alias:
        specifier: npm:real-prod@^1.0.0
        version: real-prod@1.0.0
    devDependencies:
      dev-alias:
        specifier: npm:@scope/real-dev@^2.0.0
        version: '@scope/real-dev@2.0.0(peer-dev@1.0.0)'
packages:
  '@scope/real-dev@2.0.0':
    resolution: {integrity: sha512-real-dev}
  nested-dev@3.0.0:
    resolution: {integrity: sha512-nested-dev}
  peer-dev@1.0.0:
    resolution: {integrity: sha512-peer-dev}
  real-prod@1.0.0:
    resolution: {integrity: sha512-real-prod}
snapshots:
  '@scope/real-dev@2.0.0(peer-dev@1.0.0)':
    dependencies:
      nested-alias: nested-dev@3.0.0
      peer-dev: 1.0.0
  nested-dev@3.0.0: {}
  peer-dev@1.0.0: {}
  real-prod@1.0.0: {}
`,
			wantExcludeDev: []string{"real-prod@1.0.0"},
			wantIncludeDev: []string{
				"@scope/real-dev@2.0.0",
				"nested-dev@3.0.0",
				"peer-dev@1.0.0",
				"real-prod@1.0.0",
			},
		},
		{
			name: "cyclic dependencies in both prod and dev graphs",
			lockfile: `lockfileVersion: '9.0'
importers:
  .:
    dependencies:
      prod-a:
        specifier: ^1.0.0
        version: 1.0.0
    devDependencies:
      dev-a:
        specifier: ^1.0.0
        version: 1.0.0
packages:
  dev-a@1.0.0:
    resolution: {integrity: sha512-da}
  dev-b@1.0.0:
    resolution: {integrity: sha512-db}
  prod-a@1.0.0:
    resolution: {integrity: sha512-pa}
  prod-b@1.0.0:
    resolution: {integrity: sha512-pb}
snapshots:
  dev-a@1.0.0:
    dependencies:
      dev-b: 1.0.0
  dev-b@1.0.0:
    dependencies:
      dev-a: 1.0.0
  prod-a@1.0.0:
    dependencies:
      prod-b: 1.0.0
  prod-b@1.0.0:
    dependencies:
      prod-a: 1.0.0
`,
			wantExcludeDev: []string{"prod-a@1.0.0", "prod-b@1.0.0"},
			wantIncludeDev: []string{"dev-a@1.0.0", "dev-b@1.0.0", "prod-a@1.0.0", "prod-b@1.0.0"},
		},
		{
			name: "multi-document stream keeps packageManagerDependencies and excludes project devDependencies",
			lockfile: `---
lockfileVersion: '9.0'
importers:
  .:
    configDependencies: {}
    packageManagerDependencies:
      pnpm:
        specifier: 12.0.0-rc.3
        version: 12.0.0-rc.3
packages:
  '@pnpm/exe.linux-x64@12.0.0-rc.3':
    resolution: {integrity: sha512-exe}
  pnpm@12.0.0-rc.3:
    resolution: {integrity: sha512-pnpm}
snapshots:
  '@pnpm/exe.linux-x64@12.0.0-rc.3':
    optional: true
  pnpm@12.0.0-rc.3:
    optionalDependencies:
      '@pnpm/exe.linux-x64': 12.0.0-rc.3
---
lockfileVersion: '9.0'
importers:
  .:
    dependencies:
      minimist:
        specifier: 1.2.0
        version: 1.2.0
    devDependencies:
      husky:
        specifier: ^9.1.7
        version: 9.1.7
packages:
  husky@9.1.7:
    resolution: {integrity: sha512-husky}
  minimist@1.2.0:
    resolution: {integrity: sha512-minimist}
snapshots:
  husky@9.1.7: {}
  minimist@1.2.0: {}
`,
			wantExcludeDev: []string{"@pnpm/exe.linux-x64@12.0.0-rc.3", "minimist@1.2.0", "pnpm@12.0.0-rc.3"},
			wantIncludeDev: []string{"@pnpm/exe.linux-x64@12.0.0-rc.3", "husky@9.1.7", "minimist@1.2.0", "pnpm@12.0.0-rc.3"},
		},
		{
			name: "configDependencies and packageManagerDependencies protect overlapping devDependencies within a document",
			lockfile: `lockfileVersion: '9.0'
importers:
  .:
    configDependencies:
      cfg-dep:
        specifier: ^1.0.0
        version: 1.0.0
    packageManagerDependencies:
      pm-dep:
        specifier: ^1.0.0
        version: 1.0.0
    devDependencies:
      cfg-dep:
        specifier: ^1.0.0
        version: 1.0.0
      pm-dep:
        specifier: ^1.0.0
        version: 1.0.0
      dev-only:
        specifier: ^1.0.0
        version: 1.0.0
packages:
  cfg-dep@1.0.0:
    resolution: {integrity: sha512-cfg}
  cfg-child@1.0.0:
    resolution: {integrity: sha512-cfg-child}
  dev-only@1.0.0:
    resolution: {integrity: sha512-dev}
  pm-dep@1.0.0:
    resolution: {integrity: sha512-pm}
snapshots:
  cfg-child@1.0.0: {}
  cfg-dep@1.0.0:
    dependencies:
      cfg-child: 1.0.0
  dev-only@1.0.0: {}
  pm-dep@1.0.0: {}
`,
			wantExcludeDev: []string{"cfg-child@1.0.0", "cfg-dep@1.0.0", "pm-dep@1.0.0"},
			wantIncludeDev: []string{"cfg-child@1.0.0", "cfg-dep@1.0.0", "dev-only@1.0.0", "pm-dep@1.0.0"},
		},
		{
			name: "multi-document stream preserves non-dev package when later document lists it under devDependencies",
			lockfile: `---
lockfileVersion: '9.0'
importers:
  .:
    configDependencies:
      shared-cfg:
        specifier: 1.0.0
        version: 1.0.0
    packageManagerDependencies:
      pnpm:
        specifier: 12.0.0-rc.3
        version: 12.0.0-rc.3
packages:
  pnpm@12.0.0-rc.3:
    resolution: {integrity: sha512-pnpm}
  shared-cfg@1.0.0:
    resolution: {integrity: sha512-cfg}
snapshots:
  pnpm@12.0.0-rc.3: {}
  shared-cfg@1.0.0: {}
---
lockfileVersion: '9.0'
importers:
  .:
    dependencies:
      minimist:
        specifier: 1.2.0
        version: 1.2.0
    devDependencies:
      husky:
        specifier: ^9.1.7
        version: 9.1.7
      pnpm:
        specifier: 12.0.0-rc.3
        version: 12.0.0-rc.3
      shared-cfg:
        specifier: 1.0.0
        version: 1.0.0
packages:
  husky@9.1.7:
    resolution: {integrity: sha512-husky}
  minimist@1.2.0:
    resolution: {integrity: sha512-minimist}
  pnpm@12.0.0-rc.3:
    resolution: {integrity: sha512-pnpm}
  shared-cfg@1.0.0:
    resolution: {integrity: sha512-cfg}
snapshots:
  husky@9.1.7: {}
  minimist@1.2.0: {}
  pnpm@12.0.0-rc.3: {}
  shared-cfg@1.0.0: {}
`,
			wantExcludeDev: []string{"minimist@1.2.0", "pnpm@12.0.0-rc.3", "shared-cfg@1.0.0"},
			wantIncludeDev: []string{"husky@9.1.7", "minimist@1.2.0", "pnpm@12.0.0-rc.3", "shared-cfg@1.0.0"},
		},
		{
			name: "non-exact snapshot fallbacks and string-shorthand importer versions",
			lockfile: `lockfileVersion: '9.0'
importers:
  .:
    dependencies:
      prod-bare: 1.0.0
    devDependencies:
      dev-suffixed: 1.0.0(peer@1.0.0)
      dev-bare: 1.0.0
packages:
  dev-bare-child-a@1.0.0:
    resolution: {integrity: sha512-dba}
  dev-bare-child-b@1.0.0:
    resolution: {integrity: sha512-dbb}
  dev-bare@1.0.0:
    resolution: {integrity: sha512-db}
  dev-suffixed-child@1.0.0:
    resolution: {integrity: sha512-dsc}
  dev-suffixed@1.0.0:
    resolution: {integrity: sha512-ds}
  prod-bare-child@1.0.0:
    resolution: {integrity: sha512-pbc}
  prod-bare@1.0.0:
    resolution: {integrity: sha512-pb}
snapshots:
  dev-bare-child-a@1.0.0: {}
  dev-bare-child-b@1.0.0: {}
  dev-bare@1.0.0(peer-a@1.0.0):
    dependencies:
      dev-bare-child-a: 1.0.0
  dev-bare@1.0.0(peer-b@2.0.0):
    dependencies:
      dev-bare-child-b: 1.0.0
  dev-suffixed-child@1.0.0: {}
  dev-suffixed@1.0.0:
    dependencies:
      dev-suffixed-child: 1.0.0
  prod-bare-child@1.0.0: {}
  prod-bare@1.0.0(peer@1.0.0):
    dependencies:
      prod-bare-child: 1.0.0
`,
			wantExcludeDev: []string{"prod-bare-child@1.0.0", "prod-bare@1.0.0"},
			wantIncludeDev: []string{
				"dev-bare-child-a@1.0.0",
				"dev-bare-child-b@1.0.0",
				"dev-bare@1.0.0",
				"dev-suffixed-child@1.0.0",
				"dev-suffixed@1.0.0",
				"prod-bare-child@1.0.0",
				"prod-bare@1.0.0",
			},
		},
		{
			name: "dev-only project yields empty when excluding dev dependencies",
			lockfile: `lockfileVersion: '9.0'
importers:
  .:
    devDependencies:
      husky:
        specifier: ^9.1.7
        version: 9.1.7
packages:
  husky@9.1.7:
    resolution: {integrity: sha512-husky}
snapshots:
  husky@9.1.7: {}
`,
			wantExcludeDev:  nil,
			wantIncludeDev:  []string{"husky@9.1.7"},
			wantEmptyOnExcl: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			run := func(includeDev bool) ([]string, error) {
				adapter := newGenericPnpmLockAdapter(CatalogerConfig{IncludeDevDependencies: includeDev})
				pkgs, _, err := adapter.parsePnpmLock(context.Background(), nil, nil, file.LocationReadCloser{
					Location:   file.NewLocation("pnpm-lock.yaml"),
					ReadCloser: io.NopCloser(strings.NewReader(tt.lockfile)),
				})
				var got []string
				for _, p := range pkgs {
					got = append(got, p.Name+"@"+p.Version)
				}
				sort.Strings(got)
				return got, err
			}

			gotExcl, err := run(false)
			if tt.wantEmptyOnExcl {
				require.Error(t, err)
			} else {
				require.NoError(t, err)
			}
			assert.Equal(t, tt.wantExcludeDev, gotExcl)

			gotIncl, err := run(true)
			require.NoError(t, err)
			assert.Equal(t, tt.wantIncludeDev, gotIncl)
		})
	}
}

func TestParsePnpmV9_ExcludeDevDependencies_Relationships(t *testing.T) {
	lockfile := `lockfileVersion: '9.0'
importers:
  .:
    dependencies:
      prod-parent:
        specifier: ^1.0.0
        version: 1.0.0
    devDependencies:
      dev-parent:
        specifier: ^1.0.0
        version: 1.0.0
packages:
  dev-child@1.0.0:
    resolution: {integrity: sha512-dc}
  dev-parent@1.0.0:
    resolution: {integrity: sha512-dp}
  prod-child@1.0.0:
    resolution: {integrity: sha512-pc}
  prod-parent@1.0.0:
    resolution: {integrity: sha512-pp}
snapshots:
  dev-child@1.0.0: {}
  dev-parent@1.0.0:
    dependencies:
      dev-child: 1.0.0
  prod-child@1.0.0: {}
  prod-parent@1.0.0:
    dependencies:
      prod-child: 1.0.0
`
	adapter := newGenericPnpmLockAdapter(CatalogerConfig{IncludeDevDependencies: false})
	pkgs, rels, err := adapter.parsePnpmLock(context.Background(), nil, nil, file.LocationReadCloser{
		Location:   file.NewLocation("pnpm-lock.yaml"),
		ReadCloser: io.NopCloser(strings.NewReader(lockfile)),
	})
	require.NoError(t, err)
	require.Len(t, pkgs, 2)
	assert.Equal(t, "prod-child", pkgs[0].Name)
	assert.Equal(t, "prod-parent", pkgs[1].Name)

	require.Len(t, rels, 1)
	assert.Equal(t, artifact.DependencyOfRelationship, rels[0].Type)
	assert.Equal(t, pkgs[0].ID(), rels[0].From.ID())
	assert.Equal(t, pkgs[1].ID(), rels[0].To.ID())
}

func Test_resolvePnpmV9DepRef(t *testing.T) {
	tests := []struct {
		name    string
		depName string
		verSpec string
		want    string
		wantOK  bool
	}{
		{name: "plain semver", depName: "yaml", verSpec: "2.8.3", want: "yaml@2.8.3", wantOK: true},
		{name: "scoped package", depName: "@scope/pkg", verSpec: "1.2.3", want: "@scope/pkg@1.2.3", wantOK: true},
		{name: "peer suffix", depName: "react-dom", verSpec: "18.2.0(react@18.2.0)", want: "react-dom@18.2.0(react@18.2.0)", wantOK: true},
		{name: "nested peer suffix", depName: "foo", verSpec: "1.0.0(bar@1.0.0(baz@2.0.0))", want: "foo@1.0.0(bar@1.0.0(baz@2.0.0))", wantOK: true},
		{name: "unscoped alias", depName: "my-alias", verSpec: "real-pkg@1.2.3", want: "real-pkg@1.2.3", wantOK: true},
		{name: "scoped alias with peer suffix", depName: "my-alias", verSpec: "@scope/real@1.2.3(peer@1.0.0)", want: "@scope/real@1.2.3(peer@1.0.0)", wantOK: true},
		{name: "leading slash alias", depName: "my-alias", verSpec: "/real-pkg@1.2.3", want: "real-pkg@1.2.3", wantOK: true},
		{name: "tarball URL", depName: "pkg", verSpec: "https://example.com/pkg-1.0.0.tgz", want: "pkg@https://example.com/pkg-1.0.0.tgz", wantOK: true},
		{name: "aliased tarball URL", depName: "my-alias", verSpec: "real@https://example.com/real-1.0.0.tgz", want: "real@https://example.com/real-1.0.0.tgz", wantOK: true},
		{name: "git ssh URL with at-sign after scheme", depName: "pkg", verSpec: "git+ssh://git@github.com/org/repo.git#abc", want: "pkg@git+ssh://git@github.com/org/repo.git#abc", wantOK: true},
		{name: "file dependency", depName: "local", verSpec: "file:../local", want: "local@file:../local", wantOK: true},
		{name: "aliased file dependency", depName: "alias", verSpec: "local@file:../local", want: "local@file:../local", wantOK: true},
		{name: "workspace link skipped", depName: "ws-pkg", verSpec: "link:packages/ws-pkg", want: "", wantOK: false},
		{name: "empty version skipped", depName: "pkg", verSpec: "", want: "", wantOK: false},
		{name: "empty depName non-alias skipped", depName: "", verSpec: "1.0.0", want: "", wantOK: false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, ok := resolvePnpmV9DepRef(tt.depName, tt.verSpec)
			assert.Equal(t, tt.wantOK, ok)
			assert.Equal(t, tt.want, got)
		})
	}
}

func TestWalkPnpmV9Reachable_FanInFallbackExpandsOnce(t *testing.T) {
	// Many distinct peer-suffixed refs falling back to the same bare snapshot must
	// enqueue and expand that bare snapshot only once (O(M + D), not O(M * D)).
	const fanIn = 2000
	const fanOut = 2000

	roots := make([]string, fanIn)
	for i := range fanIn {
		roots[i] = "hub@1.0.0(p" + strconv.Itoa(i) + "@1.0.0)"
	}

	deps := make(map[string]string, fanOut)
	for i := range fanOut {
		deps["d"+strconv.Itoa(i)] = "1.0.0"
	}

	index := buildPnpmV9SnapshotIndex(map[string]pnpmV9SnapshotEntry{
		"hub@1.0.0": {Dependencies: deps},
	})

	got := walkPnpmV9Reachable(roots, index)
	assert.Len(t, got, fanOut+1)
	assert.True(t, got["hub@1.0.0"])
	assert.True(t, got["d0@1.0.0"])
	assert.True(t, got["d"+strconv.Itoa(fanOut-1)+"@1.0.0"])
}
