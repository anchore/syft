package javascript

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"regexp"
	"sort"
	"strings"

	"github.com/goccy/go-yaml"
	"github.com/scylladb/go-set/strset"

	"github.com/anchore/syft/internal"
	"github.com/anchore/syft/internal/log"
	"github.com/anchore/syft/internal/unknown"
	"github.com/anchore/syft/syft/artifact"
	"github.com/anchore/syft/syft/file"
	"github.com/anchore/syft/syft/pkg"
	"github.com/anchore/syft/syft/pkg/cataloger/generic"
	"github.com/anchore/syft/syft/pkg/cataloger/internal/dependency"
)

var (
	// packageAliasExp matches aliased yarn dependencies and captures the
	// underlying npm package name instead of the local alias.
	// For example: "old-async@npm:async@0.9.2" returns "async".
	packageAliasExp = regexp.MustCompile(`^"?(?:@\w[\w-_.]*\/)?\w[\w-_.]*@npm:((?:@\w[\w-_.]*\/)?\w[\w-_.]*)@`)

	// packageNameExp matches the name of the dependency in yarn.lock
	// including scope/namespace prefix if found.
	// For example: "aws-sdk@2.706.0" returns "aws-sdk"
	//              "@babel/code-frame@^7.0.0" returns "@babel/code-frame"
	packageNameExp = regexp.MustCompile(`^"?((?:@\w[\w-_.]*\/)?\w[\w-_.]*)@`)

	// packageURLExp matches the name and version of the dependency in yarn.lock
	// from the resolved URL, including scope/namespace prefix if any.
	// For example:
	//		`resolved "https://registry.yarnpkg.com/async/-/async-3.2.3.tgz#ac53dafd3f4720ee9e8a160628f18ea91df196c9"`
	//			would return "async" and "3.2.3"
	//
	//		`resolved "https://registry.yarnpkg.com/@4lolo/resize-observer-polyfill/-/resize-observer-polyfill-1.5.2.tgz#58868fc7224506236b5550d0c68357f0a874b84b"`
	//			would return "@4lolo/resize-observer-polyfill" and "1.5.2"
	packageURLExp = regexp.MustCompile(`^resolved\s+"https://registry\.(?:yarnpkg\.com|npmjs\.org)/(.+?)/-/(?:.+?)-(\d+\..+?)\.tgz`)

	// resolvedExp matches the resolved of the dependency in yarn.lock
	// For example:
	// 		resolved "https://registry.yarnpkg.com/@types/minimatch/-/minimatch-3.0.3.tgz#3dca0e3f33b200fc7d1139c0cd96c1268cadfd9d"
	// 			would return "https://registry.yarnpkg.com/@types/minimatch/-/minimatch-3.0.3.tgz#3dca0e3f33b200fc7d1139c0cd96c1268cadfd9d"
	resolvedExp = regexp.MustCompile(`^resolved\s+"(.+?)"`)

	// yarnMultiDescriptorSeparator splits a lockfile key into the descriptors that
	// all resolve to one locator. Yarn joins those descriptors with ", ".
	yarnMultiDescriptorSeparator = regexp.MustCompile(`\s*,\s*`)
)

type yarnPackage struct {
	Name         string
	Version      string
	Resolved     string
	Integrity    string
	Dependencies map[string]string
	// Descriptors are the lockfile keys that resolve to this package, such as
	// "chalk@npm:4.1.2" or "ansi-styles@npm:^4.2.1". Several descriptors can share
	// one version, and one name can have several versions.
	Descriptors []string
}

type yarnV2PackageEntry struct {
	Version      string            `yaml:"version"`
	Resolution   string            `yaml:"resolution"`
	Checksum     string            `yaml:"checksum"`
	Dependencies map[string]string `yaml:"dependencies"`
}

type genericYarnLockAdapter struct {
	cfg             CatalogerConfig
	licenseResolver javascriptLicenseResolver
}

func newGenericYarnLockAdapter(cfg CatalogerConfig) genericYarnLockAdapter {
	return genericYarnLockAdapter{
		cfg:             cfg,
		licenseResolver: newJavascriptLicenseResolver(cfg),
	}
}

// readPackageJSONDeps reads the package.json adjacent to the given lockfile location.
// NOTE: in yarn workspaces, only the root package.json is consulted. Packages declared
// as devDependencies only in a workspace package.json (not the root) will not be detected
// as dev-only. This is a safe degradation — those packages will be included in the SBOM
// rather than incorrectly filtered out.
func readPackageJSONDeps(resolver file.Resolver, lockfileLocation file.Location) (prod, dev map[string]string) {
	prod = make(map[string]string)
	dev = make(map[string]string)

	if resolver == nil {
		return prod, dev
	}

	pkgJSONLocation := resolver.RelativeFileByPath(lockfileLocation, "package.json")
	if pkgJSONLocation == nil {
		log.WithFields("lockfile", lockfileLocation.FullNestedPath()).Debug("could not find package.json for dev dependency detection")
		return prod, dev
	}

	reader, err := resolver.FileContentsByLocation(*pkgJSONLocation)
	if err != nil {
		log.WithFields("location", pkgJSONLocation.FullNestedPath(), "error", err).Debug("could not read package.json for dev dependency detection")
		return prod, dev
	}
	defer internal.CloseAndLogError(reader, pkgJSONLocation.FullNestedPath())

	var pkgJSON packageJSON
	if err := json.NewDecoder(reader).Decode(&pkgJSON); err != nil {
		log.WithFields("location", pkgJSONLocation.FullNestedPath(), "error", err).Debug("could not parse package.json for dev dependency detection")
		return prod, dev
	}

	if pkgJSON.Dependencies != nil {
		prod = pkgJSON.Dependencies
	}
	if pkgJSON.DevDependencies != nil {
		dev = pkgJSON.DevDependencies
	}

	return prod, dev
}

// findDevOnlyPkgs returns name@version identities reachable from devDependencies and
// not from dependencies. A version is production when any path from the production
// roots reaches that lockfile entry. Edges resolve through the requested descriptor
// (name plus range), so two versions of one name keep their own dependency edges
// instead of the last entry overwriting the others.
func findDevOnlyPkgs(yarnPkgs []yarnPackage, prodDeps, devDeps map[string]string) map[string]bool {
	pkgsByID, descToID := indexYarnDescriptors(yarnPkgs)
	prodReachable := findReachableYarnIDs(prodDeps, pkgsByID, descToID)
	devReachable := findReachableYarnIDs(devDeps, pkgsByID, descToID)

	devOnly := make(map[string]bool)
	for id := range devReachable {
		if !prodReachable[id] {
			devOnly[id] = true
		}
	}

	return devOnly
}

func indexYarnDescriptors(pkgs []yarnPackage) (map[string]yarnPackage, map[string]string) {
	pkgsByID := make(map[string]yarnPackage, len(pkgs))
	descToID := make(map[string]string)
	for _, p := range pkgs {
		id := yarnPackageID(p.Name, p.Version)
		if existing, ok := pkgsByID[id]; ok {
			existing.Descriptors = append(existing.Descriptors, p.Descriptors...)
			existing.Dependencies = mergeYarnDependencies(existing.Dependencies, p.Dependencies)
			pkgsByID[id] = existing
		} else {
			pkgsByID[id] = p
		}
		for _, descriptor := range p.Descriptors {
			descToID[descriptor] = id
		}
	}
	return pkgsByID, descToID
}

// findReachableYarnIDs walks name@version nodes from package.json roots. Root and
// dependency names are visited in sorted order so the walk does not depend on map iteration.
func findReachableYarnIDs(roots map[string]string, pkgsByID map[string]yarnPackage, descToID map[string]string) map[string]bool {
	visited := make(map[string]bool)
	queue := make([]string, 0, len(roots))
	for _, name := range sortedStringMapKeys(roots) {
		queue = enqueueYarnDependency(queue, visited, name, roots[name], "", descToID)
	}

	for len(queue) > 0 {
		id := queue[0]
		queue = queue[1:]
		if visited[id] {
			continue
		}
		visited[id] = true

		p, ok := pkgsByID[id]
		if !ok {
			continue
		}
		for _, depName := range sortedStringMapKeys(p.Dependencies) {
			queue = enqueueYarnDependency(queue, visited, depName, p.Dependencies[depName], id, descToID)
		}
	}

	return visited
}

func enqueueYarnDependency(queue []string, visited map[string]bool, name, rang, parent string, descToID map[string]string) []string {
	id, ok := resolveYarnDescriptor(name, rang, descToID)
	if !ok {
		log.WithFields("name", name, "range", rang, "parent", parent).Debug("could not resolve yarn dependency descriptor")
		return queue
	}
	if visited[id] {
		return queue
	}
	return append(queue, id)
}

func resolveYarnDescriptor(name, rang string, descToID map[string]string) (string, bool) {
	for _, candidate := range yarnDescriptorCandidates(name, rang) {
		if id, ok := descToID[candidate]; ok {
			return id, true
		}
	}
	return "", false
}

// yarnDescriptorCandidates lists lockfile keys that can satisfy a requested range.
// Berry records "name@npm:<range>" even when the dependency value omits the protocol.
// Classic lockfiles record "name@<range>" with no protocol.
func yarnDescriptorCandidates(name, rang string) []string {
	rang = strings.TrimSpace(strings.Trim(rang, `"`))
	if name == "" || rang == "" {
		return nil
	}
	if yarnRangeHasProtocol(rang) {
		return []string{name + "@" + rang}
	}
	return []string{name + "@npm:" + rang, name + "@" + rang}
}

func yarnRangeHasProtocol(rang string) bool {
	colon := strings.IndexByte(rang, ':')
	if colon <= 0 {
		return false
	}
	for _, r := range rang[:colon] {
		if !strings.ContainsRune("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789+.-", r) {
			return false
		}
	}
	return true
}

func yarnDescriptorList(key string) []string {
	key = strings.TrimSpace(key)
	key = strings.TrimSuffix(key, ":")
	key = strings.TrimSpace(key)
	if key == "" {
		return nil
	}

	parts := yarnMultiDescriptorSeparator.Split(key, -1)
	descriptors := make([]string, 0, len(parts))
	for _, part := range parts {
		part = strings.TrimSpace(strings.Trim(part, `"`))
		if part == "" {
			continue
		}
		// A comma inside a requested range ("^1.0.0, <2.0.0") does not start another descriptor.
		if len(descriptors) > 0 && findPackageName(part) == "" {
			descriptors[len(descriptors)-1] += ", " + part
			continue
		}
		descriptors = append(descriptors, part)
	}
	return descriptors
}

func yarnPackageID(name, version string) string {
	return name + "@" + version
}

func addYarnPackage(pkgs []yarnPackage, index map[string]int, pkg yarnPackage) ([]yarnPackage, map[string]int) {
	if pkg.Name == "" {
		return pkgs, index
	}
	if index == nil {
		index = map[string]int{}
	}
	id := yarnPackageID(pkg.Name, pkg.Version)
	if i, ok := index[id]; ok {
		existing := &pkgs[i]
		existing.Descriptors = append(existing.Descriptors, pkg.Descriptors...)
		existing.Dependencies = mergeYarnDependencies(existing.Dependencies, pkg.Dependencies)
		if existing.Resolved == "" {
			existing.Resolved = pkg.Resolved
		}
		if existing.Integrity == "" {
			existing.Integrity = pkg.Integrity
		}
		return pkgs, index
	}
	index[id] = len(pkgs)
	return append(pkgs, pkg), index
}

func mergeYarnDependencies(dst, src map[string]string) map[string]string {
	if len(src) == 0 {
		return dst
	}
	if dst == nil {
		dst = make(map[string]string, len(src))
	}
	for name, version := range src {
		if _, exists := dst[name]; !exists {
			dst[name] = version
		}
	}
	return dst
}

func sortedStringMapKeys(values map[string]string) []string {
	if len(values) == 0 {
		return nil
	}
	keys := make([]string, 0, len(values))
	for key := range values {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	return keys
}

func parseYarnV1LockFile(reader io.ReadCloser) ([]yarnPackage, error) {
	// TODO: refactor to use bufio.Scanner for streaming line-by-line parsing instead of reading the entire file
	content, err := io.ReadAll(reader) //nolint:gocritic // stateful multi-line parser; candidate for streaming refactor
	if err != nil {
		return nil, fmt.Errorf("failed to read yarn.lock file: %w", err)
	}

	re := regexp.MustCompile(`\r?\n`)
	lines := re.Split(string(content), -1)
	var pkgs []yarnPackage
	var pkg = yarnPackage{}
	var seenPkgs = strset.New()
	dependencies := make(map[string]string)

	for _, line := range lines {
		if strings.HasPrefix(line, "#") {
			continue
		}
		// Blank lines indicate the end of a package entry, so we add the package
		// to the list and reset the dependencies
		if len(line) == 0 && len(pkg.Name) > 0 && !seenPkgs.Has(pkg.Name+"@"+pkg.Version) {
			pkg.Dependencies = dependencies
			pkgs = append(pkgs, pkg)
			seenPkgs.Add(pkg.Name + "@" + pkg.Version)
			dependencies = make(map[string]string)
			pkg = yarnPackage{}
			continue
		}
		// The first line of a package entry is the descriptor list with no leading spaces.
		// One line may name several ranges that resolve to this version.
		if !strings.HasPrefix(line, " ") {
			pkg.Descriptors = yarnDescriptorList(line)
			pkg.Name = findPackageName(line)
			continue
		}
		if strings.HasPrefix(line, "  ") && !strings.HasPrefix(line, "    ") {
			applyYarnV1Field(&pkg, strings.Trim(line, " "))
			continue
		}
		if strings.HasPrefix(line, "    ") {
			line = strings.Trim(line, " ")
			array := strings.Split(line, " ")
			if len(array) < 2 {
				// a dependency without a version constraint is malformed; skip it rather than guess
				continue
			}
			dependencyName := strings.Trim(array[0], "\"")
			dependencyVersion := strings.Trim(array[1], "\"")
			dependencies[dependencyName] = dependencyVersion
		}
	}
	// If the last package in the list is not the same as the current package, add the current package
	// to the list. In case there was no trailing new line before we hit EOF.
	if len(pkg.Name) > 0 && !seenPkgs.Has(pkg.Name+"@"+pkg.Version) {
		pkg.Dependencies = dependencies
		pkgs = append(pkgs, pkg)
		seenPkgs.Add(pkg.Name + "@" + pkg.Version)
	}

	return pkgs, nil
}

// applyYarnV1Field sets the package field described by a single (already trimmed) yarn v1 field line.
func applyYarnV1Field(pkg *yarnPackage, line string) {
	array := strings.Split(line, " ")
	// a field line may be missing its value in a malformed lockfile
	var value string
	if len(array) > 1 {
		value = strings.Trim(array[1], "\"")
	}
	switch array[0] {
	case "version":
		pkg.Version = value
	case "resolved":
		name, version, resolved := findResolvedPackageAndVersion(line)
		if name != "" && version != "" && resolved != "" {
			pkg.Name = name
			pkg.Version = version
			pkg.Resolved = resolved
		} else {
			pkg.Resolved = value
		}
	case "integrity":
		pkg.Integrity = value
	}
}

func parseYarnLockYaml(reader io.ReadCloser) ([]yarnPackage, error) {
	var lockfile = map[string]yarnV2PackageEntry{}
	if err := yaml.NewDecoder(reader, yaml.AllowDuplicateMapKey()).Decode(&lockfile); err != nil {
		return nil, fmt.Errorf("failed to unmarshal yarn v2 lockfile: %w", err)
	}

	// Berry decodes into a map, so key order is random. Sort before merging duplicate
	// locators so the package list does not depend on that order.
	keys := make([]string, 0, len(lockfile))
	for key := range lockfile {
		keys = append(keys, key)
	}
	sort.Strings(keys)

	var pkgs []yarnPackage
	index := map[string]int{}
	for _, key := range keys {
		value := lockfile[key]
		packageName := findPackageName(key)
		if packageName == "" {
			log.WithFields("key", key).Error("unable to parse yarn v2 package key")
			continue
		}

		pkgs, index = addYarnPackage(pkgs, index, yarnPackage{
			Name:         packageName,
			Version:      value.Version,
			Resolved:     value.Resolution,
			Integrity:    value.Checksum,
			Dependencies: value.Dependencies,
			Descriptors:  yarnDescriptorList(key),
		})
	}

	return pkgs, nil
}

func (a genericYarnLockAdapter) parseYarnLock(ctx context.Context, resolver file.Resolver, _ *generic.Environment, reader file.LocationReadCloser) ([]pkg.Package, []artifact.Relationship, error) {
	// in the case we find yarn.lock files in the node_modules directories, skip those
	// as the whole purpose of the lock file is for the specific dependencies of the project
	if pathContainsNodeModulesDirectory(reader.LocalPath()) {
		return nil, nil, nil
	}

	// TODO: refactor to detect version from the first line via bufio.Scanner, then dispatch to a streaming parser
	data, err := io.ReadAll(reader) //nolint:gocritic // two-pass parse: version detection then format-specific parsing
	if err != nil {
		return nil, nil, fmt.Errorf("failed to load yarn.lock file: %w", err)
	}
	// Reset the reader to the beginning of the file
	reader.ReadCloser = io.NopCloser(bytes.NewBuffer(data))

	var yarnPkgs []yarnPackage
	// v1 Yarn lockfiles are not YAML, so we need to parse them as a special case. They typically
	// include a comment line that indicates the version. I.e. "# yarn lockfile v1"
	if strings.Contains(string(data), "# yarn lockfile v1") {
		yarnPkgs, err = parseYarnV1LockFile(reader)
	} else {
		yarnPkgs, err = parseYarnLockYaml(reader)
	}
	if err != nil {
		return nil, nil, fmt.Errorf("failed to parse yarn.lock file: %w", err)
	}

	// get dependencies from sibling package.json for dev dependency detection
	prodDeps, devDeps := readPackageJSONDeps(resolver, reader.Location)

	devOnlyPkgs := findDevOnlyPkgs(yarnPkgs, prodDeps, devDeps)

	packages := make([]pkg.Package, 0, len(yarnPkgs))
	for _, p := range yarnPkgs {
		if devOnlyPkgs[yarnPackageID(p.Name, p.Version)] && !a.cfg.IncludeDevDependencies {
			continue
		}
		packages = append(packages, newYarnLockPackage(ctx, a.licenseResolver, resolver, reader.Location, p.Name, p.Version, p.Resolved, p.Integrity, p.Dependencies))
	}

	pkg.Sort(packages)

	return packages, dependency.Resolve(yarnLockDependencySpecifier, packages), unknown.IfEmptyf(packages, "unable to determine packages")
}

func findPackageName(line string) string {
	if matches := packageAliasExp.FindStringSubmatch(line); len(matches) >= 2 {
		return matches[1]
	}
	if matches := packageNameExp.FindStringSubmatch(line); len(matches) >= 2 {
		return matches[1]
	}

	return ""
}

func findResolvedPackageAndVersion(line string) (string, string, string) {
	var resolved string
	if matches := resolvedExp.FindStringSubmatch(line); len(matches) >= 2 {
		resolved = matches[1]
	}
	if matches := packageURLExp.FindStringSubmatch(line); len(matches) >= 2 {
		return matches[1], matches[2], resolved
	}

	return "", "", ""
}
