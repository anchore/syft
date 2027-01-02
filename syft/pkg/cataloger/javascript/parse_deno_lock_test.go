package javascript

import (
	"testing"

	"github.com/anchore/syft/syft/artifact"
	"github.com/anchore/syft/syft/file"
	"github.com/anchore/syft/syft/pkg"
	"github.com/anchore/syft/syft/pkg/cataloger/internal/pkgtest"
)

func TestParseDenoLock(t *testing.T) {
	fixture := "test-fixtures/deno/deno.lock"

	expectedPkgs := []pkg.Package{
		{
			Name:     "@std/bytes",
			Version:  "1.0.2",
			PURL:     "pkg:npm/%40std/bytes@1.0.2?repository_url=https%3A%2F%2Fjsr.io",
			Language: pkg.JavaScript,
			Type:     pkg.NpmPkg,
			Metadata: pkg.DenoLockEntry{
				Integrity: "fbdee322bbd8c599a6af186a1603b3355e59a5fb1baa139f8f4c3c9a1b3e3d57",
			},
		},
		{
			Name:     "@std/encoding",
			Version:  "1.0.5",
			PURL:     "pkg:npm/%40std/encoding@1.0.5?repository_url=https%3A%2F%2Fjsr.io",
			Language: pkg.JavaScript,
			Type:     pkg.NpmPkg,
			Metadata: pkg.DenoLockEntry{
				Integrity:    "ecf363d4fc25bd85bd915ff6733a7e79b67e0e7806334af15f4645c569fefc04",
				Dependencies: []string{"jsr:@std/bytes@^1.0.0"},
			},
		},
		{
			Name:     "chalk",
			Version:  "5.3.0",
			PURL:     "pkg:npm/chalk@5.3.0",
			Language: pkg.JavaScript,
			Type:     pkg.NpmPkg,
			Metadata: pkg.NpmPackageLockEntry{
				Integrity: "sha512-dLitG79d+GV1Nb/VYcCDFivJeK1hiukt9QjRNVOsUtTy1rR1YJsmpGGTZ3qJos+uw7WmWF4wUwBd9jxjocFC2w==",
			},
		},
		{
			Name:     "deno.land/std",
			Version:  "0.140.0",
			PURL:     "pkg:npm/deno.land%2Fstd@0.140.0?repository_url=https%3A%2F%2Fdeno.land",
			Language: pkg.JavaScript,
			Type:     pkg.NpmPkg,
			Metadata: pkg.DenoRemoteLockEntry{
				URL:       "https://deno.land/std@0.140.0/path/mod.ts",
				Integrity: "d3e68d0abb393fb0bf94a6d07c46ec31dc755b544b13144dee931d8d5f06a52d",
			},
		},
		{
			// npm key carries a resolved peer dependency suffix ("_typescript@6.0.3")
			Name:     "typedoc",
			Version:  "0.28.19",
			PURL:     "pkg:npm/typedoc@0.28.19",
			Language: pkg.JavaScript,
			Type:     pkg.NpmPkg,
			Metadata: pkg.NpmPackageLockEntry{
				Integrity: "sha512-TYPEDOCtestfixtureintegrityAAAA==",
			},
		},
		{
			// scoped npm key with a scope-encoded ("+") peer dependency suffix
			Name:     "@algolia/autocomplete-preset-algolia",
			Version:  "1.17.9",
			PURL:     "pkg:npm/%40algolia/autocomplete-preset-algolia@1.17.9",
			Language: pkg.JavaScript,
			Type:     pkg.NpmPkg,
			Metadata: pkg.NpmPackageLockEntry{
				Integrity: "sha512-ALGOLIAtestfixtureintegrityBBBB==",
			},
		},
	}

	for i := range expectedPkgs {
		expectedPkgs[i].Locations.Add(file.NewLocation(fixture))
	}

	// @std/encoding depends  => @std/bytes
	expectedRelationships := []artifact.Relationship{
		{
			From: expectedPkgs[0], // @std/bytes main
			To:   expectedPkgs[1], // @std/encoding dep
			Type: artifact.DependencyOfRelationship,
		},
	}

	adapter := newGenericDenoLockAdapter(DefaultCatalogerConfig())
	pkgtest.TestFileParser(t, fixture, adapter.parseDenoLock, expectedPkgs, expectedRelationships)
}

// npm packages in deno.lock must emit dependency-of relationships both for
// npm-to-npm and JSR-to-npm dependencies, not just JSR-to-JSR.
func TestParseDenoLockNpmDependencies(t *testing.T) {
	fixture := "test-fixtures/deno-npm-deps/deno.lock"

	expectedPkgs := []pkg.Package{
		{
			Name:     "@hono/hono",
			Version:  "4.13.18",
			PURL:     "pkg:npm/%40hono/hono@4.13.18?repository_url=https%3A%2F%2Fjsr.io",
			Language: pkg.JavaScript,
			Type:     pkg.NpmPkg,
			Metadata: pkg.DenoLockEntry{
				Integrity: "2e9a294f8ed5ca8f0dddf08927ad46111e756f3329f1483db550cd60757f7e21",
			},
		},
		{
			Name:     "@hono/zod-validator",
			Version:  "0.9.1",
			PURL:     "pkg:npm/%40hono/zod-validator@0.9.1?repository_url=https%3A%2F%2Fjsr.io",
			Language: pkg.JavaScript,
			Type:     pkg.NpmPkg,
			Metadata: pkg.DenoLockEntry{
				Integrity:    "d395d5437509890184c593ce117e48cbe887e1f556b15d4cc27c39367599c69f",
				Dependencies: []string{"jsr:@hono/hono", "npm:zod"},
			},
		},
		{
			Name:     "has-flag",
			Version:  "4.0.0",
			PURL:     "pkg:npm/has-flag@4.0.0",
			Language: pkg.JavaScript,
			Type:     pkg.NpmPkg,
			Metadata: pkg.NpmPackageLockEntry{
				Integrity: "sha512-EykJT/Q1KjTWctppgIAgfSO0tKVuZUjhgMr17kqTumMl6Afv3EISleU7qZUzoXDFTAHTDC4NOoG/ZxU3EvlMPQ==",
			},
		},
		{
			Name:     "supports-color",
			Version:  "7.2.0",
			PURL:     "pkg:npm/supports-color@7.2.0",
			Language: pkg.JavaScript,
			Type:     pkg.NpmPkg,
			Metadata: pkg.NpmPackageLockEntry{
				Integrity:    "sha512-qpCAvRl9stuOHveKsn7HncJRvv501qIacKzQlO/+Lwxc9+0q2wLyv4Dfvt80/DPn2pqOBsJdDiogXGR9+OvwRw==",
				Dependencies: map[string]string{"has-flag": ""},
			},
		},
		{
			Name:     "zod",
			Version:  "4.6.7",
			PURL:     "pkg:npm/zod@4.6.7",
			Language: pkg.JavaScript,
			Type:     pkg.NpmPkg,
			Metadata: pkg.NpmPackageLockEntry{
				Integrity: "sha512-g8W2D2kU6a8untc053fX1uVBKzM7yqAxW/3zwk83+6RyF2+SKOuV+c0wBDhUwzV1PaGapmZH+rmcUzPf+3CGwg==",
			},
		},
	}

	for i := range expectedPkgs {
		expectedPkgs[i].Locations.Add(file.NewLocation(fixture))
	}

	expectedRelationships := []artifact.Relationship{
		{
			From: expectedPkgs[0], // @hono/hono
			To:   expectedPkgs[1], // @hono/zod-validator (JSR-to-JSR)
			Type: artifact.DependencyOfRelationship,
		},
		{
			From: expectedPkgs[4], // zod
			To:   expectedPkgs[1], // @hono/zod-validator (JSR-to-npm)
			Type: artifact.DependencyOfRelationship,
		},
		{
			From: expectedPkgs[2], // has-flag
			To:   expectedPkgs[3], // supports-color (npm-to-npm)
			Type: artifact.DependencyOfRelationship,
		},
	}

	adapter := newGenericDenoLockAdapter(DefaultCatalogerConfig())
	pkgtest.TestFileParser(t, fixture, adapter.parseDenoLock, expectedPkgs, expectedRelationships)
}

func Test_corruptDenoLock(t *testing.T) {
	adapter := newGenericDenoLockAdapter(DefaultCatalogerConfig())
	pkgtest.NewCatalogTester().
		FromFile(t, "test-fixtures/deno/corrupt/deno.lock").
		WithError().
		TestParser(t, adapter.parseDenoLock)
}
