package python

import (
	"context"
	"fmt"
	"path"
	"strings"

	"github.com/anchore/syft/internal"
	"github.com/anchore/syft/internal/log"
	"github.com/anchore/syft/internal/relationship"
	"github.com/anchore/syft/syft/artifact"
	"github.com/anchore/syft/syft/file"
	"github.com/anchore/syft/syft/pkg"
	"github.com/anchore/syft/syft/pkg/cataloger/internal/dependency"
)

func poetryLockDependencySpecifier(p pkg.Package) dependency.Specification {
	meta, ok := p.Metadata.(pkg.PythonPoetryLockEntry)
	if !ok {
		log.Tracef("cataloger failed to extract poetry lock metadata for package %+v", p.Name)
		return dependency.Specification{}
	}

	// this package reference always includes the package name and no extras
	provides := []string{packageRef(p.Name, "")}

	var requires []string
	// add required dependencies (those which a marker is not present indicating it is explicitly optional or needs an extra marker)
	for _, dep := range meta.Dependencies {
		if isDependencyForExtra(dep) {
			continue
		}

		// we always have the base package requirement without any extras to get base dependencies
		requires = append(requires, packageRef(dep.Name, ""))

		// if there are extras, we need to add a requirement for each extra individually
		// for example:
		//    uvicorn = {version = ">=0.12.0", extras = ["standard", "else"]}
		// then we must install uvicorn with the extras "standard" and "else" to satisfy the requirement
		for _, extra := range dep.Extras {
			// always refer to extras with the package name (e.g. name[extra])
			// note: this must always be done independent of other extras (e.g.  name[extra1] and name[extra2] separately
			// is correct and name[extra1,extra2] will result in dependency resolution failure)
			requires = append(requires, packageRef(dep.Name, extra))
		}
	}

	var variants []dependency.ProvidesRequires
	for _, extra := range meta.Extras {
		variants = append(variants,
			dependency.ProvidesRequires{
				// always refer to extras with the package name (e.g. name[extra])
				// note: this must always be done independent of other extras (e.g.  name[extra1] and name[extra2] separately
				// is correct and name[extra1,extra2] will result in dependency resolution failure)
				Provides: []string{packageRef(p.Name, extra.Name)},
				Requires: extractPackageNames(extra.Dependencies),
			},
		)
	}

	return dependency.Specification{
		ProvidesRequires: dependency.ProvidesRequires{
			Provides: provides,
			Requires: requires,
		},
		Variants: variants,
	}
}

func isDependencyForExtra(dep pkg.PythonPoetryLockDependencyEntry) bool {
	return strings.Contains(dep.Markers, "extra ==")
}

func packageRef(name, extra string) string {
	// normalize both package name and extra to ensure case-insensitive matching per Python packaging spec
	// https://packaging.python.org/en/latest/specifications/name-normalization/
	cleanName := normalize(strings.TrimSpace(name))
	cleanExtra := normalize(strings.TrimSpace(extra))
	if cleanExtra == "" {
		return cleanName
	}
	return cleanName + "[" + cleanExtra + "]"
}

func pdmLockDependencySpecifier(p pkg.Package) dependency.Specification {
	meta, ok := p.Metadata.(pkg.PythonPdmLockEntry)
	if !ok {
		log.Tracef("cataloger failed to extract pdm lock metadata for package %+v", p.Name)
		return dependency.Specification{}
	}

	// base package provides the package name without extras
	provides := []string{p.Name}

	// base requirements from Dependencies field
	var requires []string
	for _, dep := range meta.Dependencies {
		depName := extractPackageName(dep)
		if depName == "" {
			continue
		}
		requires = append(requires, depName)
	}

	// create variants for each extras combination
	var variants []dependency.ProvidesRequires
	for _, extraVariant := range meta.Extras {
		// each extra in the variant provides packagename[extra]
		var variantProvides []string
		for _, extra := range extraVariant.Extras {
			variantProvides = append(variantProvides, packageRef(p.Name, extra))
		}

		// extract dependencies for this variant, excluding self-references
		var variantRequires []string
		for _, dep := range extraVariant.Dependencies {
			depName := extractPackageName(dep)
			if depName == "" || depName == p.Name {
				// skip empty or self-references (e.g., coverage[toml] depends on coverage==7.4.1)
				continue
			}
			variantRequires = append(variantRequires, depName)
		}

		if len(variantProvides) > 0 {
			variants = append(variants, dependency.ProvidesRequires{
				Provides: variantProvides,
				Requires: variantRequires,
			})
		}
	}

	return dependency.Specification{
		ProvidesRequires: dependency.ProvidesRequires{
			Provides: provides,
			Requires: requires,
		},
		Variants: variants,
	}
}

func wheelEggDependencySpecifier(p pkg.Package) dependency.Specification {
	meta, ok := p.Metadata.(pkg.PythonPackage)
	if !ok {
		log.Tracef("cataloger failed to extract wheel/egg metadata for package %+v", p.Name)
		return dependency.Specification{}
	}

	provides := []string{p.Name}

	var requires []string
	// extract dependencies from the Requires-Dist field
	// note: this also includes Extras, which are currently partially supported.
	// Specifically, we claim that a package needs all extra dependencies and a relationship will be created
	// if that dependency happens to be installed. We currently do not do any version constraint resolution
	// or similar behaviors to ensure what is installed will function correctly. This is somewhat consistent with
	// how extras function, where there tends to be a try/except around imports as an indication if that extra
	// functionality should be executed or not (there isn't a package declaration to reference at runtime).
	for _, depSpecifier := range meta.RequiresDist {
		depSpecifier = extractPackageName(depSpecifier)
		if depSpecifier == "" {
			continue
		}
		requires = append(requires, depSpecifier)
	}

	return dependency.Specification{
		ProvidesRequires: dependency.ProvidesRequires{
			Provides: provides,
			Requires: requires,
		},
	}
}

// extractPackageName removes any extras, version constraints or environment markers from a dependency specifier string.
// For example: "requests[security] >= 2.8.1 ; python_version < '3'" becomes "requests"
func extractPackageName(s string) string {
	// examples:
	// requests [security,tests]		--> requests
	// requests >= 2.8.1			--> requests
	// requests (>= 2.8.1)			--> requests
	// requests ; python_version < "2.7"	--> requests

	name := strings.TrimSpace(internal.SplitAny(s, "[(<!=>~;")[0])
	// normalize the name to match how packages are stored (lowercase, with hyphens instead of underscores)
	return normalize(name)
}

// extractPackageNames applies extractPackageName to each string in the slice.
func extractPackageNames(ss []string) []string {
	var names []string
	for _, s := range ss {
		names = append(names, extractPackageName(s))
	}
	return names
}

func wheelEggRelationships(ctx context.Context, resolver file.Resolver, pkgs []pkg.Package, rels []artifact.Relationship, err error) ([]pkg.Package, []artifact.Relationship, error) {
	if err != nil {
		return pkgs, rels, err
	}

	pkgsBySitePackageAndName := make(map[string]map[string]pkg.Package)

	for _, p := range pkgs {
		sitePackagesDir := deriveSitePackageDir(p)
		if pkgsBySitePackageAndName[sitePackagesDir] == nil {
			pkgsBySitePackageAndName[sitePackagesDir] = make(map[string]pkg.Package)
		}
		pkgsBySitePackageAndName[sitePackagesDir][p.Name] = p
	}

	addSymlinkedSitePackages(ctx, resolver, pkgs, pkgsBySitePackageAndName)

	var sitePackagesDirs []string
	for site := range pkgsBySitePackageAndName {
		sitePackagesDirs = append(sitePackagesDirs, site)
	}

	venvs, globalSitePackages, err := findVirtualEnvs(ctx, resolver, sitePackagesDirs)
	if err != nil {
		return nil, nil, err
	}

	relationshipsProcessor := dependency.Processor(wheelEggDependencySpecifier)
	relationshipIndex := relationship.NewIndex(rels...)

	// create relationships between packages within each global site package directory
	for _, globalSitePackage := range globalSitePackages {
		sitePkgs := collectPackages(pkgsBySitePackageAndName, []string{globalSitePackage})
		_, siteRels, err := relationshipsProcessor(sitePkgs, nil, nil)
		if err != nil {
			return nil, nil, fmt.Errorf("failed to resolve relationships for global site package %q: %w", globalSitePackage, err)
		}
		relationshipIndex.Add(siteRels...)
	}

	// create relationships between packages within each virtual env site package directory (that doesn't link to a global site-packages directory)
	for _, venv := range venvs {
		if venv.IncludeSystemSitePackages {
			continue
		}
		sitePkgs := collectPackages(pkgsBySitePackageAndName, []string{venv.SitePackagesPath})
		_, siteRels, err := relationshipsProcessor(sitePkgs, nil, nil)
		if err != nil {
			return nil, nil, fmt.Errorf("failed to resolve relationships for virtualenv site package %q: %w", venv.SitePackagesPath, err)
		}
		relationshipIndex.Add(siteRels...)
	}

	// create relationships between packages within each virtual env site package directory (that links to a global site package directory)
	for _, venv := range venvs {
		if !venv.IncludeSystemSitePackages {
			continue
		}

		globalSitePackage := venv.matchSystemPackagesPath(globalSitePackages)

		sitePkgs := collectPackages(pkgsBySitePackageAndName, []string{venv.SitePackagesPath, globalSitePackage})
		_, siteRels, err := relationshipsProcessor(sitePkgs, nil, nil)
		if err != nil {
			return nil, nil, fmt.Errorf("failed to resolve relationships for virtualenv + global site package path %q + %q: %w", venv.SitePackagesPath, globalSitePackage, err)
		}

		relationshipIndex.Add(siteRels...)
	}

	return pkgs, relationshipIndex.All(), err
}

func collectPackages(pkgsBySitePackageAndName map[string]map[string]pkg.Package, sites []string) []pkg.Package {
	// get packages for all sites, preferring packages from earlier sites for packages with the same name

	pkgByName := make(map[string]struct{})
	var pkgs []pkg.Package
	for _, site := range sites {
		for name, p := range pkgsBySitePackageAndName[site] {
			if _, ok := pkgByName[name]; !ok {
				pkgByName[name] = struct{}{}
				pkgs = append(pkgs, p)
			}
		}
	}

	return pkgs
}

func deriveSitePackageDir(p pkg.Package) string {
	for _, l := range packagePrimaryLocations(p) {
		sitePackageDir := extractSitePackageDir(l.LocalPath())
		if sitePackageDir != "" {
			return sitePackageDir
		}
	}
	return ""
}

func packagePrimaryLocations(p pkg.Package) []file.Location {
	var locs []file.Location
	for _, l := range p.Locations.ToSlice() {
		a, ok := l.Annotations[pkg.EvidenceAnnotationKey]
		if !ok {
			continue
		}
		if a == pkg.PrimaryEvidenceAnnotation {
			locs = append(locs, l)
		}
	}
	return locs
}

func extractSitePackageDir(p string) string {
	// walk up the path until we find a site-packages or dist-packages directory
	fields := strings.Split(path.Dir(p), "/")
	for i := len(fields) - 1; i >= 0; i-- {
		if fields[i] == "site-packages" || fields[i] == "dist-packages" {
			return path.Join(fields[:i+1]...)
		}
	}
	return ""
}

// addSymlinkedSitePackages indexes packages under any site-packages/dist-packages directory
// that references their metadata via symlinks (e.g., Nix python.withPackages environments).
func addSymlinkedSitePackages(
	ctx context.Context,
	resolver file.Resolver,
	pkgs []pkg.Package,
	pkgsBySitePackageAndName map[string]map[string]pkg.Package,
) {
	if len(pkgs) == 0 || resolver == nil {
		return
	}

	pkgByPrimaryPath := make(map[string]pkg.Package, len(pkgs))
	knownMetadataDirs := make(map[string]struct{}, len(pkgs))
	for _, p := range pkgs {
		for _, l := range packagePrimaryLocations(p) {
			clean := strings.TrimLeft(path.Clean(l.LocalPath()), "/")
			pkgByPrimaryPath[clean] = p
			if base := path.Base(clean); base == "METADATA" || base == "PKG-INFO" {
				knownMetadataDirs[path.Dir(clean)] = struct{}{}
			}
		}
	}

	for loc := range resolver.AllLocations(ctx) {
		p := loc.LocalPath()
		if !strings.Contains(p, "site-packages") && !strings.Contains(p, "dist-packages") {
			continue
		}

		siteDir := extractSitePackageDir(p)
		if siteDir == "" {
			continue
		}

		candidates := metadataLookupCandidates(p, pkgByPrimaryPath, knownMetadataDirs)
		if len(candidates) == 0 {
			continue
		}

		resolvedLocs, err := resolver.FilesByPath(candidates...)
		if err != nil || len(resolvedLocs) == 0 {
			continue
		}

		for _, rl := range resolvedLocs {
			resolvedKey := strings.TrimLeft(path.Clean(rl.LocalPath()), "/")
			matchedPkg, ok := pkgByPrimaryPath[resolvedKey]
			if !ok {
				continue
			}
			if pkgsBySitePackageAndName[siteDir] == nil {
				pkgsBySitePackageAndName[siteDir] = make(map[string]pkg.Package)
			}
			if _, exists := pkgsBySitePackageAndName[siteDir][matchedPkg.Name]; !exists {
				pkgsBySitePackageAndName[siteDir][matchedPkg.Name] = matchedPkg
			}
		}
	}
}

func metadataLookupCandidates(
	p string,
	pkgByPrimaryPath map[string]pkg.Package,
	knownMetadataDirs map[string]struct{},
) []string {
	clean := strings.TrimLeft(path.Clean(p), "/")
	base := path.Base(clean)
	lowerBase := strings.ToLower(base)

	switch {
	case strings.HasSuffix(lowerBase, ".dist-info"):
		if _, known := knownMetadataDirs[clean]; known {
			return nil
		}
		return []string{path.Join(p, "METADATA")}

	case strings.HasSuffix(lowerBase, ".egg-info"):
		if _, known := knownMetadataDirs[clean]; known {
			return nil
		}
		if _, known := pkgByPrimaryPath[clean]; known {
			return nil
		}
		return []string{p, path.Join(p, "PKG-INFO")}

	case base == "METADATA" || base == "PKG-INFO":
		parentLower := strings.ToLower(path.Base(path.Dir(clean)))
		if !strings.HasSuffix(parentLower, ".dist-info") && !strings.HasSuffix(parentLower, ".egg-info") {
			return nil
		}
		if _, known := pkgByPrimaryPath[clean]; known {
			return nil
		}
		return []string{p}

	default:
		return nil
	}
}
