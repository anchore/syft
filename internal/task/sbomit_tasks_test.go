package task

import (
	"context"
	"crypto"
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/sbomit/sbomit/pkg/resolve"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/anchore/syft/internal/sbomsync"
	"github.com/anchore/syft/syft/artifact"
	"github.com/anchore/syft/syft/cataloging"
	"github.com/anchore/syft/syft/cataloging/filecataloging"
	"github.com/anchore/syft/syft/file"
	"github.com/anchore/syft/syft/pkg"
	"github.com/anchore/syft/syft/sbom"
)

// an in-toto statement recording the files opened by a build that installed six@1.16.0 and attrs@26.1.0
const sbomitTestAttestation = `{
  "_type": "https://in-toto.io/Statement/v0.1",
  "predicateType": "https://witness.testifysec.com/attestation-collection/v0.1",
  "predicate": {
    "name": "build",
    "attestations": [{
      "type": "https://witness.dev/attestations/command-run/v0.1",
      "attestation": {
        "cmd": [],
        "processes": [{
          "openedfiles": {
            "/venv/lib/python3.12/site-packages/six-1.16.0.dist-info/METADATA": {"sha256": "0000000000000000000000000000000000000000000000000000000000000001"},
            "/venv/lib/python3.12/site-packages/attrs-26.1.0.dist-info/METADATA": {"sha256": "0000000000000000000000000000000000000000000000000000000000000002"}
          }
        }]
      }
    }]
  }
}`

// enabledSBOMit leaves Accept nil, as a library caller would, so the task must fall back to the default rules.
func enabledSBOMit(prune bool) cataloging.SBOMitConfig {
	return cataloging.SBOMitConfig{Enabled: true, Prune: prune}
}

func Test_sbomitTask_VerifyAndAddPackages(t *testing.T) {
	t.Chdir(t.TempDir())
	attestation := file.NewLocation("build.attestation.json")
	require.NoError(t, os.WriteFile(attestation.RealPath, []byte(sbomitTestAttestation), 0o600))

	cataloged := pkg.Package{Name: "six", Version: "1.16.0", Type: pkg.PythonPkg}
	cataloged.SetID()
	s := &sbom.SBOM{Artifacts: sbom.Artifacts{Packages: pkg.NewCollection(cataloged)}}

	tsk := NewSBOMitTask(CatalogingFactoryConfig{}, enabledSBOMit(false))
	require.NoError(t, tsk.Execute(context.Background(), file.NewMockResolverForPaths(attestation.RealPath), sbomsync.NewBuilder(s)))

	relatedToAttestation := func(id artifact.ID) bool {
		return slices.ContainsFunc(s.Relationships, func(r artifact.Relationship) bool {
			return r.From.ID() == id && r.To.ID() == attestation.Coordinates.ID() && r.Type == artifact.AttestedByRelationship
		})
	}

	// the task emits only attested-by edges: evident-by comes from package locations alone
	for _, r := range s.Relationships {
		assert.Equal(t, artifact.AttestedByRelationship, r.Type)
	}

	// a package already cataloged is attested by the attestation, not duplicated
	assert.Len(t, s.Artifacts.Packages.PackagesByName("six"), 1)
	assert.True(t, relatedToAttestation(cataloged.ID()), "the cataloged package must be attested by the attestation")

	// the relationship carries what the attestation observed
	i := slices.IndexFunc(s.Relationships, func(r artifact.Relationship) bool {
		return r.From.ID() == cataloged.ID() && r.To.ID() == attestation.Coordinates.ID()
	})
	require.GreaterOrEqual(t, i, 0)
	assert.Equal(t, artifact.AttestedByMetadata{
		Observations: []artifact.AttestationObservation{{
			Source:   "path",
			PkgMgr:   "pip",
			Location: "/venv/lib/python3.12/site-packages/six-1.16.0.dist-info/METADATA",
			Digests:  []artifact.AttestationDigest{{Algorithm: "sha256", Value: "0000000000000000000000000000000000000000000000000000000000000001"}},
		}},
	}, s.Relationships[i].Data)

	// a package only the attestation knows of is added, and related to it
	added := s.Artifacts.Packages.PackagesByName("attrs")
	require.Len(t, added, 1)
	assert.Equal(t, "26.1.0", added[0].Version)
	assert.Equal(t, pkg.PythonPkg, added[0].Type)
	assert.Equal(t, "sbomit", added[0].FoundBy)
	assert.True(t, relatedToAttestation(added[0].ID()), "the added package must be attested by the attestation")
	// the attestation is the added package's primary evidence, which yields its evident-by {primary} edge
	locations := added[0].Locations.ToSlice()
	require.Len(t, locations, 1)
	assert.Equal(t, attestation.Coordinates, locations[0].Coordinates)
	assert.Equal(t, pkg.PrimaryEvidenceAnnotation, locations[0].Annotations[pkg.EvidenceAnnotationKey])
}

func Test_sbomitTask_Prune(t *testing.T) {
	t.Chdir(t.TempDir())
	attestation := file.NewLocation("build.attestation.json")
	require.NoError(t, os.WriteFile(attestation.RealPath, []byte(sbomitTestAttestation), 0o600))

	newPkg := func(name, version string, typ pkg.Type) pkg.Package {
		p := pkg.Package{Name: name, Version: version, Type: typ}
		p.SetID()
		return p
	}
	attested := newPkg("six", "1.16.0", pkg.PythonPkg)
	unattested := newPkg("requests", "2.32.0", pkg.PythonPkg)
	otherVersion := newPkg("attrs", "25.0.0", pkg.PythonPkg)
	uncovered := newPkg("libc6", "2.36", pkg.DebPkg)
	otherTarget := newPkg("react", "18.3.1", pkg.NpmPkg)

	run := func(t *testing.T, cfg cataloging.SBOMitConfig) *sbom.SBOM {
		t.Helper()
		s := &sbom.SBOM{Artifacts: sbom.Artifacts{Packages: pkg.NewCollection(attested, unattested, otherVersion, uncovered, otherTarget)}}
		require.NoError(t, NewSBOMitTask(CatalogingFactoryConfig{}, cfg).Execute(context.Background(), file.NewMockResolverForPaths(attestation.RealPath), sbomsync.NewBuilder(s)))
		return s
	}
	has := func(s *sbom.SBOM, p pkg.Package) bool { return s.Artifacts.Packages.Package(p.ID()) != nil }

	t.Run("without prune, nothing is removed", func(t *testing.T) {
		s := run(t, enabledSBOMit(false))
		for _, p := range []pkg.Package{attested, unattested, otherVersion, uncovered, otherTarget} {
			assert.True(t, has(s, p), "%s should be kept", p.Name)
		}
	})

	t.Run("prune removes uncorroborated packages of every ecosystem sbomit resolves", func(t *testing.T) {
		s := run(t, enabledSBOMit(true))
		assert.True(t, has(s, attested), "an attested package is kept")
		assert.False(t, has(s, unattested), "a python package the attestation does not show is pruned")
		assert.False(t, has(s, otherVersion), "a python package at a version the attestation does not show is pruned")
		assert.False(t, has(s, otherTarget), "an npm package is pruned though the attestation shows no npm at all: it belongs to another build")
		assert.True(t, has(s, uncovered), "a deb package is kept: sbomit cannot resolve debs, so no attestation could show one")
		assert.Len(t, s.Artifacts.Packages.PackagesByName("attrs"), 1, "the attested attrs version is added")
	})

	t.Run("evidence the rules don't accept neither adds a package nor keeps one from prune", func(t *testing.T) {
		cfg := enabledSBOMit(true)
		cfg.Accept = map[string][]string{"pip": {cataloging.SBOMitDownloadEvidence}} // the attestation only has pip paths
		s := run(t, cfg)
		assert.False(t, has(s, attested), "six is only seen on disk, which no longer counts for pip")
		assert.Empty(t, s.Artifacts.Packages.PackagesByName("attrs"), "attrs is not added")
		assert.True(t, has(s, uncovered))
	})

	t.Run("prune keeps packages without a name or version: they can never be corroborated", func(t *testing.T) {
		noVersion := newPkg("main-module", "", pkg.GoModulePkg)
		stubbed := newPkg("project", cataloging.UnknownStubValue, pkg.PythonPkg)
		s := &sbom.SBOM{Artifacts: sbom.Artifacts{Packages: pkg.NewCollection(noVersion, stubbed, unattested)}}
		require.NoError(t, NewSBOMitTask(CatalogingFactoryConfig{}, enabledSBOMit(true)).Execute(context.Background(), file.NewMockResolverForPaths(attestation.RealPath), sbomsync.NewBuilder(s)))
		assert.True(t, has(s, noVersion), "a package with no version is kept")
		assert.True(t, has(s, stubbed), "a package with a stubbed version is kept")
		assert.False(t, has(s, unattested), "a versioned package the attestation does not show is still pruned")
	})

	t.Run("prune is skipped when no attestation resolves", func(t *testing.T) {
		s := &sbom.SBOM{Artifacts: sbom.Artifacts{Packages: pkg.NewCollection(unattested)}}
		require.NoError(t, NewSBOMitTask(CatalogingFactoryConfig{}, enabledSBOMit(true)).Execute(context.Background(), file.NewMockResolverForPaths(), sbomsync.NewBuilder(s)))
		assert.True(t, has(s, unattested))
	})
}

func Test_accepts(t *testing.T) {
	path := func(pkgMgr string) resolve.Evidence {
		return resolve.Evidence{Source: resolve.SourcePath, PkgMgr: pkgMgr}
	}
	download := func(pkgMgr string, artifact bool) resolve.Evidence {
		return resolve.Evidence{Source: resolve.SourceNetwork, PkgMgr: pkgMgr, Artifact: artifact}
	}
	var defaults map[string][]string
	trustUV := map[string][]string{"uv": {"path", "download"}}
	trustAll := map[string][]string{"*": {"path", "download"}}

	tests := []struct {
		name     string
		accept   map[string][]string
		evidence []resolve.Evidence
		want     bool
	}{
		{name: "installed, seen on disk", accept: defaults, evidence: []resolve.Evidence{path("pip"), download("pip", true)}, want: true},
		{name: "fetched by pip, never installed", accept: defaults, evidence: []resolve.Evidence{download("pip", true)}, want: false},
		{name: "fetched by gradle, never installed", accept: defaults, evidence: []resolve.Evidence{download("gradle", true)}, want: false},
		{name: "fetched by pnpm, whose store paths carry versions", accept: defaults, evidence: []resolve.Evidence{download("pnpm", true)}, want: false},
		{name: "tarball downloaded by npm", accept: defaults, evidence: []resolve.Evidence{download("npm", true)}, want: true},
		{name: "only npm registry metadata", accept: defaults, evidence: []resolve.Evidence{download("npm", false)}, want: false},
		{name: "an entry covers its package manager", accept: trustUV, evidence: []resolve.Evidence{download("uv", true)}, want: true},
		{name: "others fall to *", accept: trustUV, evidence: []resolve.Evidence{download("pip", true)}, want: false},
		{name: "* covers every package manager", accept: trustAll, evidence: []resolve.Evidence{download("gradle", true)}, want: true},
		{name: "an entry replaces * for its package manager", accept: map[string][]string{"*": {"path"}, "pip": {"download"}}, evidence: []resolve.Evidence{path("pip")}, want: false},
		{name: "an entry for one package manager keeps npm's default", accept: map[string][]string{"pip": {"path", "download"}}, evidence: []resolve.Evidence{download("npm", true)}, want: true},
		{name: "an entry for one package manager keeps the default *", accept: trustUV, evidence: []resolve.Evidence{path("pip")}, want: true},
		{name: "an entry overrides npm's default", accept: map[string][]string{"npm": {"path"}}, evidence: []resolve.Evidence{download("npm", true)}, want: false},
		{name: "later evidence is still judged after an unmatched one", accept: defaults, evidence: []resolve.Evidence{download("pip", true), path("pip")}, want: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rules := cataloging.SBOMitConfig{Accept: tt.accept}.AcceptRules()
			assert.Equal(t, tt.want, accepts(rules, resolve.Package{Evidence: tt.evidence}))
		})
	}
}

func Test_sbomitTask_ExplicitAttestations(t *testing.T) {
	t.Chdir(t.TempDir())
	// the scan target holds two builds' attestations: another target's, showing nothing, and the one to document
	other := "frontend/other.attestation.json"
	build := "backend/build.attestation.json"
	// and an attestation outside the scan target, on the host
	host := "ci/host.attestation.json"
	for _, dir := range []string{"frontend", "backend", "ci"} {
		require.NoError(t, os.MkdirAll(dir, 0o700))
	}
	require.NoError(t, os.WriteFile(other, []byte(`{"_type": "https://in-toto.io/Statement/v0.1", "predicate": {"attestations": []}}`), 0o600))
	require.NoError(t, os.WriteFile(build, []byte(sbomitTestAttestation), 0o600))
	require.NoError(t, os.WriteFile(host, []byte(sbomitTestAttestation), 0o600))
	resolver := file.NewMockResolverForPaths(other, build)
	// a host attestation is recorded at the path it was named by, as an external file

	run := func(t *testing.T, attestations ...string) (*sbom.SBOM, error) {
		t.Helper()
		six := pkg.Package{Name: "six", Version: "1.16.0", Type: pkg.PythonPkg}
		six.SetID()
		s := &sbom.SBOM{Artifacts: sbom.Artifacts{Packages: pkg.NewCollection(six)}}
		cfg := enabledSBOMit(true)
		cfg.Attestations = attestations
		return s, NewSBOMitTask(CatalogingFactoryConfig{}, cfg).Execute(context.Background(), resolver, sbomsync.NewBuilder(s))
	}
	// the attesting files, by path, with the filesystem each is from
	attestedBy := func(s *sbom.SBOM) map[string]string {
		paths := make(map[string]string)
		for _, r := range s.Relationships {
			if c, ok := r.To.(file.Coordinates); ok && r.Type == artifact.AttestedByRelationship {
				paths[c.RealPath] = c.FileSystemID
			}
		}
		return paths
	}

	for _, tt := range []struct {
		name         string
		attestations []string
		want         map[string]string
	}{
		{name: "an in-tree path", attestations: []string{build}, want: map[string]string{build: ""}},
		{name: "an in-tree glob", attestations: []string{"backend/*.attestation.json"}, want: map[string]string{build: ""}},
		{name: "a host path", attestations: []string{host}, want: map[string]string{host: file.ExternalFileSystemID}},
		{name: "an in-tree path and a host path", attestations: []string{build, host}, want: map[string]string{build: "", host: file.ExternalFileSystemID}},
	} {
		t.Run("naming "+tt.name+" uses only what it names", func(t *testing.T) {
			s, err := run(t, tt.attestations...)
			require.NoError(t, err)
			assert.Len(t, s.Artifacts.Packages.PackagesByName("six"), 1, "six is corroborated by the named attestation and kept")
			assert.Len(t, s.Artifacts.Packages.PackagesByName("attrs"), 1, "attrs is added from the named attestation")
			assert.Equal(t, tt.want, attestedBy(s), "exactly the named attestations attest packages")
		})
	}

	t.Run("a host attestation is digested with the configured hashers; in-tree ones are left to the file digest cataloger", func(t *testing.T) {
		digestsOf := func(t *testing.T, files filecataloging.Config) map[file.Coordinates][]string {
			t.Helper()
			s := &sbom.SBOM{Artifacts: sbom.Artifacts{Packages: pkg.NewCollection()}}
			cfg := enabledSBOMit(true)
			cfg.Attestations = []string{build, host}
			factoryCfg := CatalogingFactoryConfig{FilesConfig: files}
			require.NoError(t, NewSBOMitTask(factoryCfg, cfg).Execute(context.Background(), resolver, sbomsync.NewBuilder(s)))
			algorithms := make(map[file.Coordinates][]string)
			for c, digests := range s.Artifacts.FileDigests {
				for _, d := range digests {
					algorithms[c] = append(algorithms[c], d.Algorithm)
				}
			}
			return algorithms
		}
		hostCoordinates := file.NewCoordinates(host, file.ExternalFileSystemID)
		owned := func(hashers ...crypto.Hash) filecataloging.Config {
			return filecataloging.Config{Selection: file.FilesOwnedByPackageSelection, Hashers: hashers}
		}

		assert.Equal(t, map[file.Coordinates][]string{hostCoordinates: {"sha1", "sha256"}}, digestsOf(t, owned(crypto.SHA1, crypto.SHA256)))
		assert.Equal(t, map[file.Coordinates][]string{hostCoordinates: {"sha1"}}, digestsOf(t, owned(crypto.SHA1)))
		assert.Empty(t, digestsOf(t, owned()), "no hashers configured")
		assert.Empty(t, digestsOf(t, filecataloging.Config{Selection: file.NoFilesSelection, Hashers: []crypto.Hash{crypto.SHA256}}), "no files selected")
	})

	t.Run("a named attestation found nowhere fails the task, even beside one that is found", func(t *testing.T) {
		s, err := run(t, build, "ci/missing.attestation.json")
		require.ErrorContains(t, err, "missing.attestation.json")
		assert.Len(t, s.Artifacts.Packages.PackagesByName("six"), 1, "nothing is pruned when a named attestation is missing")
	})

	t.Run("a named glob that matches nothing in the scan target fails the task", func(t *testing.T) {
		_, err := run(t, build, "ci/*.attestation.json")
		require.ErrorContains(t, err, `"ci/*.attestation.json" matched no files in the scan target`)
	})

	t.Run("a broken attestation is skipped when discovered, and fails the task when named", func(t *testing.T) {
		broken := "backend/broken.attestation.json"
		require.NoError(t, os.WriteFile(broken, []byte(`not an attestation`), 0o600))
		discover := file.NewMockResolverForPaths(broken, build)
		six := pkg.Package{Name: "six", Version: "1.16.0", Type: pkg.PythonPkg}
		six.SetID()

		s := &sbom.SBOM{Artifacts: sbom.Artifacts{Packages: pkg.NewCollection(six)}}
		require.NoError(t, NewSBOMitTask(CatalogingFactoryConfig{}, enabledSBOMit(true)).Execute(context.Background(), discover, sbomsync.NewBuilder(s)))
		assert.Len(t, s.Artifacts.Packages.PackagesByName("attrs"), 1, "the other discovered attestation is still used")

		cfg := enabledSBOMit(true)
		cfg.Attestations = []string{build, broken}
		s = &sbom.SBOM{Artifacts: sbom.Artifacts{Packages: pkg.NewCollection(six)}}
		err := NewSBOMitTask(CatalogingFactoryConfig{}, cfg).Execute(context.Background(), discover, sbomsync.NewBuilder(s))
		require.ErrorContains(t, err, "broken.attestation.json")
	})

	t.Run("naming attestations leaves the default globs untouched", func(t *testing.T) {
		before := slices.Clone(attestationGlobs)
		_, err := run(t, build)
		require.NoError(t, err)
		assert.Equal(t, before, attestationGlobs)
	})
}

// witnessAttestation is a helper function that generates a minimal witness-style in-toto attestation with the given
// files and downloaded URLs.
func witnessAttestation(t *testing.T, paths, downloads []string) []byte {
	t.Helper()
	openedFiles := map[string]map[string]string{}
	for _, p := range paths {
		openedFiles[p] = map[string]string{"sha256": "00"}
	}
	userAgents := map[string]string{"registry.npmjs.org": "npm/11.0.0", "files.pythonhosted.org": "pip/25.0"}
	var connections []any
	for _, d := range downloads {
		u, err := url.Parse(d)
		require.NoError(t, err)
		connections = append(connections, map[string]any{
			"protocol":    "https",
			"destination": map[string]any{"hostname": u.Hostname()},
			"http_exchanges": []any{map[string]any{
				"request":  map[string]any{"method": "GET", "url": d, "headers": map[string]any{"User-Agent": []string{userAgents[u.Hostname()]}}},
				"response": map[string]any{"status_code": 200, "body": map[string]any{"hash": "00", "size": 1}},
			}},
		})
	}
	data, err := json.Marshal(map[string]any{
		"_type":         "https://in-toto.io/Statement/v0.1",
		"predicateType": "https://witness.testifysec.com/attestation-collection/v0.1",
		"predicate": map[string]any{"name": "build", "attestations": []any{
			map[string]any{"type": "https://witness.dev/attestations/command-run/v0.1", "attestation": map[string]any{"cmd": []string{}, "processes": []any{map[string]any{"openedfiles": openedFiles}}}},
			map[string]any{"type": "https://witness.dev/attestations/network-trace/v0.1", "attestation": map[string]any{"network_trace": map[string]any{"connections": connections}}},
		}},
	})
	require.NoError(t, err)
	return data
}

// Ensure that each package manager scenario covers the motivating examples. Each test covers a single package manager
// scenario (converting in-toto and syft's cataloger inputs into the final set of SBOMit compliant packages)
func Test_sbomitTask_PackageManagers(t *testing.T) {
	type outcome int
	const (
		attested outcome = iota // the cataloged package gets an attested-by edge and is not duplicated
		added                   // a new package with wantPURL is added and attested
		ignored                 // nothing is added or attested
	)
	catalog := func(name, version string, typ pkg.Type) *pkg.Package {
		p := pkg.Package{Name: name, Version: version, Type: typ}
		p.SetID()
		return &p
	}

	tests := []struct {
		name      string
		paths     []string
		downloads []string
		cataloged *pkg.Package
		want      outcome
		wantPURL  string
	}{
		{
			name:      "pip: dist-info directory (name normalized to the cataloged one)",
			paths:     []string{"/venv/lib/python3.12/site-packages/python_dateutil-2.9.0.post0.dist-info/METADATA"},
			cataloged: catalog("python-dateutil", "2.9.0.post0", pkg.PythonPkg),
			want:      attested,
		},
		{
			name:      "pip: the build used another version than the one cataloged, so both are kept",
			paths:     []string{"/venv/lib/python3.12/site-packages/hatchling-1.32.4.dist-info/METADATA"},
			cataloged: catalog("hatchling", "1.28.0", pkg.PythonPkg),
			want:      added,
			wantPURL:  "pkg:pypi/hatchling@1.32.4",
		},
		{
			name:      "pip: a download alone is not enough by default",
			downloads: []string{"https://files.pythonhosted.org:443/packages/5f/80/91f/hatchling-1.32.4-py3-none-any.whl"},
			want:      ignored,
		},
		{
			name:      "conda: package cache index.json",
			paths:     []string{"/opt/conda/pkgs/affine-3.0.1-pyhecae5ae_0/info/index.json"},
			cataloged: catalog("affine", "3.0.1", pkg.CondaPkg),
			want:      attested,
		},
		{
			name:      "npm: installs flat, so the download is the only evidence, which is enough for npm",
			downloads: []string{"https://registry.npmjs.org:443/@actions/exec/-/exec-3.0.0.tgz"},
			want:      added,
			wantPURL:  "pkg:npm/@actions/exec@3.0.0",
		},
		{
			name:      "pnpm: virtual store directory",
			paths:     []string{"/app/node_modules/.pnpm/@actions+core@1.11.1/node_modules/@actions/core/package.json"},
			cataloged: catalog("@actions/core", "1.11.1", pkg.NpmPkg),
			want:      attested,
		},
		{
			name:      "yarn berry: cache zip, with the scope recovered from node_modules",
			paths:     []string{"/app/.yarn/cache/@aashutoshrathi-word-wrap-npm-1.2.6-5b1d95e487-6eebd12a5c.zip", "/app/node_modules/@aashutoshrathi/word-wrap/index.js"},
			cataloged: catalog("@aashutoshrathi/word-wrap", "1.2.6", pkg.NpmPkg),
			want:      attested,
		},
		{
			name:     "go modules: module cache (case-encoded path)",
			paths:    []string{"/root/go/pkg/mod/cache/download/github.com/!burnt!sushi/toml/@v/v1.6.0.zip"},
			want:     added,
			wantPURL: "pkg:golang/github.com/BurntSushi/toml@v1.6.0",
		},
		{
			name:      "go vendor: modules.txt names no versions sbomit can use, so vendored modules are left to syft",
			paths:     []string{"/src/vendor/modules.txt"},
			cataloged: catalog("github.com/pkg/errors", "v0.9.1", pkg.GoModulePkg),
			want:      ignored,
		},
		{
			name:      "cargo: registry cache crate",
			paths:     []string{"/root/.cargo/registry/cache/index.crates.io-1949cf8c6b5b557f/anstream-0.6.17.crate"},
			cataloged: catalog("anstream", "0.6.17", pkg.RustPkg),
			want:      attested,
		},
		{
			name:      "maven: local repository",
			paths:     []string{"/root/.m2/repository/org/apache/commons/commons-lang3/3.12.0/commons-lang3-3.12.0.jar"},
			cataloged: catalog("commons-lang3", "3.12.0", pkg.JavaPkg),
			want:      attested,
		},
		{
			name:     "gradle: module cache",
			paths:    []string{"/home/u/.gradle/caches/modules-2/files-2.1/antlr/antlr/2.7.7/83cd2cd674a217ade95a4bb83a8a14f351f48bd0/antlr-2.7.7.jar"},
			want:     added,
			wantPURL: "pkg:maven/antlr/antlr@2.7.7",
		},
		{
			name:      "untested package managers (dpkg, apk, rpm): nothing sbomit can resolve",
			paths:     []string{"/var/lib/dpkg/status", "/lib/apk/db/installed", "/var/lib/rpm/rpmdb.sqlite"},
			cataloged: catalog("libc6", "2.36", pkg.DebPkg),
			want:      ignored,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			attestation := filepath.Join(t.TempDir(), "build.intoto.json")
			require.NoError(t, os.WriteFile(attestation, witnessAttestation(t, tt.paths, tt.downloads), 0o600))

			s := &sbom.SBOM{Artifacts: sbom.Artifacts{Packages: pkg.NewCollection()}}
			if tt.cataloged != nil {
				s.Artifacts.Packages.Add(*tt.cataloged)
			}
			before := s.Artifacts.Packages.PackageCount()
			cfg := enabledSBOMit(false)
			cfg.Attestations = []string{attestation}
			require.NoError(t, NewSBOMitTask(CatalogingFactoryConfig{}, cfg).Execute(context.Background(), file.NewMockResolverForPaths(), sbomsync.NewBuilder(s)))

			attestedIDs := map[artifact.ID]bool{}
			for _, r := range s.Relationships {
				require.Equal(t, artifact.AttestedByRelationship, r.Type)
				attestedIDs[r.From.ID()] = true
			}

			switch tt.want {
			case attested:
				assert.Equal(t, before, s.Artifacts.Packages.PackageCount(), "no package is added")
				assert.True(t, attestedIDs[tt.cataloged.ID()], "the cataloged package is attested")
			case added:
				assert.Equal(t, before+1, s.Artifacts.Packages.PackageCount(), "one package is added beside any cataloged one")
				var purls []string
				for p := range s.Artifacts.Packages.Enumerate() {
					if p.FoundBy == "sbomit" {
						purls = append(purls, p.PURL)
						assert.True(t, attestedIDs[p.ID()], "the added package is attested")
					}
				}
				assert.Equal(t, []string{tt.wantPURL}, purls)
			case ignored:
				assert.Equal(t, before, s.Artifacts.Packages.PackageCount(), "no package is added")
				assert.Empty(t, attestedIDs, "nothing is attested")
			}
		})
	}
}

// Cross package manager cases.
func Test_sbomitTask_Reconcile(t *testing.T) {
	newPkg := func(name, version string, typ pkg.Type, locations ...file.Location) pkg.Package {
		p := pkg.Package{Name: name, Version: version, Type: typ, Locations: file.NewLocationSet(locations...)}
		p.SetID()
		return p
	}
	run := func(t *testing.T, attestations [][]byte, cataloged ...pkg.Package) *sbom.SBOM {
		t.Helper()
		dir := t.TempDir()
		cfg := enabledSBOMit(false)
		for i, data := range attestations {
			path := filepath.Join(dir, fmt.Sprintf("build-%d.intoto.json", i))
			require.NoError(t, os.WriteFile(path, data, 0o600))
			cfg.Attestations = append(cfg.Attestations, path)
		}
		s := &sbom.SBOM{Artifacts: sbom.Artifacts{Packages: pkg.NewCollection(cataloged...)}}
		require.NoError(t, NewSBOMitTask(CatalogingFactoryConfig{}, cfg).Execute(context.Background(), file.NewMockResolverForPaths(), sbomsync.NewBuilder(s)))
		return s
	}
	// the attested-by relationships from a package
	attestedBy := func(s *sbom.SBOM, id artifact.ID) []artifact.Relationship {
		var out []artifact.Relationship
		for _, r := range s.Relationships {
			if r.From.ID() == id && r.Type == artifact.AttestedByRelationship {
				out = append(out, r)
			}
		}
		return out
	}
	sixPath := []string{"/venv/lib/python3.12/site-packages/six-1.16.0.dist-info/METADATA"}

	t.Run("every cataloged copy of the attested package is attested", func(t *testing.T) {
		a := newPkg("six", "1.16.0", pkg.PythonPkg, file.NewLocation("/app/requirements.txt"))
		b := newPkg("six", "1.16.0", pkg.PythonPkg, file.NewLocation("/app/poetry.lock"))
		require.NotEqual(t, a.ID(), b.ID())
		s := run(t, [][]byte{witnessAttestation(t, sixPath, nil)}, a, b)
		assert.Equal(t, 2, s.Artifacts.Packages.PackageCount(), "no package is added")
		assert.Len(t, attestedBy(s, a.ID()), 1)
		assert.Len(t, attestedBy(s, b.ID()), 1)
	})

	t.Run("the same name and version in another ecosystem is not a match", func(t *testing.T) {
		npmSix := newPkg("six", "1.16.0", pkg.NpmPkg)
		s := run(t, [][]byte{witnessAttestation(t, sixPath, nil)}, npmSix)
		assert.Empty(t, attestedBy(s, npmSix.ID()), "the npm package is not attested by a pip install")
		var added []string
		for p := range s.Artifacts.Packages.Enumerate() {
			if p.FoundBy == "sbomit" {
				added = append(added, p.PURL)
			}
		}
		assert.Equal(t, []string{"pkg:pypi/six@1.16.0"}, added)
	})

	t.Run("a package two attestations show is added once and attested by both", func(t *testing.T) {
		att := witnessAttestation(t, sixPath, nil)
		s := run(t, [][]byte{att, att})
		six := s.Artifacts.Packages.PackagesByName("six")
		require.Len(t, six, 1, "the second attestation finds the package the first added")
		assert.Len(t, attestedBy(s, six[0].ID()), 2)
	})

	t.Run("the artifact digest is recorded where the registry publishes a comparable one", func(t *testing.T) {
		crate := newPkg("anstream", "0.6.17", pkg.RustPkg)
		jar := newPkg("commons-lang3", "3.12.0", pkg.JavaPkg)
		s := run(t, [][]byte{witnessAttestation(t, []string{
			"/root/.cargo/registry/cache/index.crates.io-1949cf8c6b5b557f/anstream-0.6.17.crate",
			"/root/.m2/repository/org/apache/commons/commons-lang3/3.12.0/commons-lang3-3.12.0.jar",
		}, nil)}, crate, jar)

		metadataOf := func(id artifact.ID) artifact.AttestedByMetadata {
			rels := attestedBy(s, id)
			require.Len(t, rels, 1)
			md, ok := rels[0].Data.(artifact.AttestedByMetadata)
			require.True(t, ok)
			return md
		}
		assert.Equal(t, &artifact.AttestationDigest{Algorithm: "sha256", Value: "00"}, metadataOf(crate.ID()).ArtifactDigest, "crates.io publishes the crate's sha256")
		assert.Nil(t, metadataOf(jar.ID()).ArtifactDigest, "a jar's digest stays on its observation")
	})
}
