package task

import (
	"context"
	"crypto"
	"os"
	"slices"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/sbomit/sbomit/pkg/resolve"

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
