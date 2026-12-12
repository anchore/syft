package javascript

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sort"
	"strings"

	"github.com/anchore/syft/internal/log"
	"github.com/anchore/syft/internal/unknown"
	"github.com/anchore/syft/syft/artifact"
	"github.com/anchore/syft/syft/file"
	"github.com/anchore/syft/syft/pkg"
	"github.com/anchore/syft/syft/pkg/cataloger/generic"
	"github.com/anchore/syft/syft/pkg/cataloger/internal/dependency"
)

// packageLock represents a JavaScript package.lock json file
type packageLock struct {
	Requires        bool `json:"requires"`
	LockfileVersion int  `json:"lockfileVersion"`
	Dependencies    map[string]lockDependency
	Packages        map[string]lockPackage
}

// lockDependency represents a single package dependency listed in the package.lock json file
type lockDependency struct {
	Version      string                    `json:"version"`
	Resolved     string                    `json:"resolved"`
	Integrity    string                    `json:"integrity"`
	Dev          bool                      `json:"dev"`
	Dependencies map[string]lockDependency `json:"dependencies"`
}

type lockPackage struct {
	Name         string             `json:"name"` // only present in the root package entry (named "")
	Version      string             `json:"version"`
	Resolved     string             `json:"resolved"`
	Integrity    string             `json:"integrity"`
	License      packageLockLicense `json:"license"`
	Dev          bool               `json:"dev"`
	Link         bool               `json:"link"`
	Dependencies map[string]string  `json:"dependencies"`
}

// packageLockLicense
type packageLockLicense []string

type genericPackageLockAdapter struct {
	cfg             CatalogerConfig
	licenseResolver javascriptLicenseResolver
}

func newGenericPackageLockAdapter(cfg CatalogerConfig) genericPackageLockAdapter {
	return genericPackageLockAdapter{
		cfg:             cfg,
		licenseResolver: newJavascriptLicenseResolver(cfg),
	}
}

// parsePackageLock parses a package-lock.json and returns the discovered JavaScript packages.
func (a genericPackageLockAdapter) parsePackageLock(ctx context.Context, resolver file.Resolver, _ *generic.Environment, reader file.LocationReadCloser) ([]pkg.Package, []artifact.Relationship, error) {
	// in the case we find package-lock.json files in the node_modules directories, skip those
	// as the whole purpose of the lock file is for the specific dependencies of the root project
	if pathContainsNodeModulesDirectory(reader.LocalPath()) {
		return nil, nil, nil
	}

	var pkgs []pkg.Package
	dec := json.NewDecoder(reader)

	var lock packageLock
	for {
		if err := dec.Decode(&lock); errors.Is(err, io.EOF) {
			break
		} else if err != nil {
			return nil, nil, fmt.Errorf("failed to parse package-lock.json file: %w", err)
		}
	}

	var relationships []artifact.Relationship

	if lock.LockfileVersion == 1 {
		pkgs = append(pkgs, a.packageLockV1Packages(ctx, resolver, reader.Location, lock.Dependencies)...)
		pkg.Sort(pkgs)
		relationships = dependency.Resolve(packageLockDependencySpecifier, pkgs)
	}

	if lock.LockfileVersion == 2 || lock.LockfileVersion == 3 {
		pkgByLockPath := make(map[string]pkg.Package, len(lock.Packages))
		for lockPath, pkgMeta := range lock.Packages {
			name := lockPath
			if name == "" {
				if pkgMeta.Name == "" {
					continue
				}
				name = pkgMeta.Name
			}

			// skip packages that are only present as a dev dependency
			if !a.cfg.IncludeDevDependencies && pkgMeta.Dev {
				continue
			}

			// handles alias names
			if pkgMeta.Name != "" {
				name = pkgMeta.Name
			}

			newPkg := newPackageLockV2Package(ctx, a.licenseResolver, resolver, reader.Location, getNameFromPath(name), pkgMeta)
			pkgs = append(pkgs, newPkg)
			pkgByLockPath[lockPath] = newPkg
		}

		pkg.Sort(pkgs)
		relationships = resolvePackageLockV2Relationships(lock.Packages, pkgByLockPath)
	}

	return pkgs, relationships, unknown.IfEmptyf(pkgs, "unable to determine packages")
}

// resolvePackageLockV2Relationships resolves npm package-lock v2/v3 dependency edges using
// Node.js node_modules ancestor directory scoping so nested multi-version packages are not
// falsely linked across unrelated parents.
func resolvePackageLockV2Relationships(lockPackages map[string]lockPackage, pkgByLockPath map[string]pkg.Package) []artifact.Relationship {
	paths := make([]string, 0, len(pkgByLockPath))
	for lockPath := range pkgByLockPath {
		paths = append(paths, lockPath)
	}
	sort.Strings(paths)

	type edgeKey struct {
		from artifact.ID
		to   artifact.ID
	}
	seen := make(map[edgeKey]struct{})
	var relationships []artifact.Relationship

	for _, lockPath := range paths {
		parentPkg := pkgByLockPath[lockPath]
		pkgMeta, ok := lockPackages[lockPath]
		if !ok || len(pkgMeta.Dependencies) == 0 {
			continue
		}

		depNames := make([]string, 0, len(pkgMeta.Dependencies))
		for depName := range pkgMeta.Dependencies {
			depNames = append(depNames, depName)
		}
		sort.Strings(depNames)

		for _, depName := range depNames {
			depPkg, found := resolveNodeModulesDependency(lockPath, depName, lockPackages, pkgByLockPath)
			if !found || depPkg.ID() == parentPkg.ID() {
				continue
			}
			key := edgeKey{from: depPkg.ID(), to: parentPkg.ID()}
			if _, exists := seen[key]; exists {
				continue
			}
			seen[key] = struct{}{}
			relationships = append(relationships, artifact.Relationship{
				From: depPkg,
				To:   parentPkg,
				Type: artifact.DependencyOfRelationship,
			})
		}
	}

	return relationships
}

func resolveNodeModulesDependency(
	parentLockPath string,
	depName string,
	lockPackages map[string]lockPackage,
	pkgByLockPath map[string]pkg.Package,
) (pkg.Package, bool) {
	scope := parentLockPath
	for {
		var candidate string
		if scope == "" {
			candidate = "node_modules/" + depName
		} else {
			candidate = scope + "/node_modules/" + depName
		}

		if depPkg, exists := pkgByLockPath[candidate]; exists {
			// Follow workspace link entries (e.g. "node_modules/ws": {"resolved": "packages/ws", "link": true})
			if meta, ok := lockPackages[candidate]; ok && meta.Link && meta.Resolved != "" {
				if targetPkg, targetExists := pkgByLockPath[meta.Resolved]; targetExists {
					return targetPkg, true
				}
			}
			return depPkg, true
		}

		if scope == "" {
			return pkg.Package{}, false
		}

		if idx := strings.LastIndex(scope, "/node_modules/"); idx >= 0 {
			scope = scope[:idx]
		} else if strings.HasPrefix(scope, "node_modules/") {
			scope = ""
		} else if idx := strings.LastIndex(scope, "/"); idx >= 0 {
			scope = scope[:idx]
		} else {
			scope = ""
		}
	}
}

func (a genericPackageLockAdapter) packageLockV1Packages(ctx context.Context, resolver file.Resolver, location file.Location, dependencies map[string]lockDependency) []pkg.Package {
	var pkgs []pkg.Package
	seen := make(map[string]struct{})

	var walk func(map[string]lockDependency)
	walk = func(dependencies map[string]lockDependency) {
		for name, pkgMeta := range dependencies {
			// Skipping a dev-only dependency also skips its dev-only subtree.
			if !a.cfg.IncludeDevDependencies && pkgMeta.Dev {
				continue
			}

			p := newPackageLockV1Package(ctx, a.licenseResolver, resolver, location, name, pkgMeta)
			if _, exists := seen[p.PURL]; !exists {
				pkgs = append(pkgs, p)
				seen[p.PURL] = struct{}{}
			}

			walk(pkgMeta.Dependencies)
		}
	}

	walk(dependencies)
	return pkgs
}

func (licenses *packageLockLicense) UnmarshalJSON(data []byte) (err error) {
	// The license field could be either a string or an array.

	// 1. An array
	var arr []string
	if err := json.Unmarshal(data, &arr); err == nil {
		*licenses = arr
		return nil
	}

	// 2. A string
	var str string
	if err = json.Unmarshal(data, &str); err == nil {
		*licenses = make([]string, 1)
		(*licenses)[0] = str
		return nil
	}

	// debug the content we did not expect
	if len(data) > 0 {
		log.WithFields("license", string(data)).Debug("Unable to parse the following `license` value in package-lock.json")
	}

	// 3. Unexpected
	// In case we are unable to parse the license field,
	// i.e if we have not covered the full specification,
	// we do not want to throw an error, instead assign nil.
	return nil
}

func getNameFromPath(path string) string {
	parts := strings.Split(path, "node_modules/")
	return parts[len(parts)-1]
}
