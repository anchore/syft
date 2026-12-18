package erlang

import (
	"context"

	"github.com/anchore/syft/internal/log"
	"github.com/anchore/syft/internal/unknown"
	"github.com/anchore/syft/syft/artifact"
	"github.com/anchore/syft/syft/file"
	"github.com/anchore/syft/syft/pkg"
	"github.com/anchore/syft/syft/pkg/cataloger/generic"
)

// parseRebarLock parses a rebar.lock and returns the discovered Elixir packages.
//

func parseRebarLock(_ context.Context, _ file.Resolver, _ *generic.Environment, reader file.LocationReadCloser) ([]pkg.Package, []artifact.Relationship, error) {
	doc, err := parseErlang(reader)
	if err != nil {
		return nil, nil, err
	}

	pkgMap := make(map[string]*pkg.Package)

	// rebar.lock structure is:
	// [
	//   ["version", [
	//     [<<"app-name">>, source, level]...
	//   ],
	//   [
	//     [pkg_hash, [
	//       [<<"app-name">>, <<"package-hash">>]
	//     ],
	//     [pkg_hash_ext, [
	//       [<<"app-name">>, <<"package-hash">>]
	//     ]
	//   ]
	// ]
	//
	// where source is one of:
	//   {pkg, <<"hex-package-name">>, <<"version">>}
	//   {git, "url", {ref, "commit"}}
	//   {git_subdir, "url", {ref, "commit"}, "subdir"}

	versions := doc.Get(0)
	deps := versions.Get(1)

	for _, dep := range deps.Slice() {
		appName := dep.Get(0).String()
		name, version := nameAndVersionFromRebarSource(appName, dep.Get(1))

		p := newPackageFromRebar(
			pkg.ErlangRebarLockEntry{
				Name:    name,
				Version: version,
			},
			reader.WithAnnotation(pkg.EvidenceAnnotationKey, pkg.PrimaryEvidenceAnnotation),
		)

		// hashes are keyed by the app name, not the hex package name
		pkgMap[appName] = &p
	}

	hashes := doc.Get(1)
	for _, hashStruct := range hashes.Slice() {
		hashType := hashStruct.Get(0).String()

		for _, hashValue := range hashStruct.Get(1).Slice() {
			name := hashValue.Get(0).String()
			hash := hashValue.Get(1).String()

			sourcePkg := pkgMap[name]
			if sourcePkg == nil {
				log.WithFields("package", name).Debug("unable find source package")
				continue
			}
			metadata, ok := sourcePkg.Metadata.(pkg.ErlangRebarLockEntry)
			if !ok {
				log.WithFields("package", name).Debug("unable to extract rebar.lock metadata to add hash metadata")
				continue
			}

			switch hashType {
			case "pkg_hash":
				metadata.PkgHash = hash
			case "pkg_hash_ext":
				metadata.PkgHashExt = hash
			}
			sourcePkg.Metadata = metadata
		}
	}

	var packages []pkg.Package
	for _, p := range pkgMap {
		p.SetID()
		packages = append(packages, *p)
	}
	return packages, nil, unknown.IfEmptyf(packages, "unable to determine packages")
}

// nameAndVersionFromRebarSource returns the package name and version described by the source of a rebar.lock entry.
func nameAndVersionFromRebarSource(appName string, source erlangNode) (string, string) {
	name := appName
	version := source.Get(2).String()

	switch source.Get(0).String() {
	case "pkg":
		// the app name can differ from the hex package it is fetched from, e.g. for
		// {deps, [{my_app, {pkg, hex_package}}]}, so prefer the package name from the source
		if pkgName := source.Get(1).String(); pkgName != "" {
			name = pkgName
		}
	case "git", "git_subdir":
		// capture the locked commit, since there is no version specified
		version = source.Get(2).Get(1).String()
	}

	return name, version
}

// integrity check
var _ generic.Parser = parseRebarLock
