package golang

import (
	"bytes"
	"context"
	"debug/macho"
	"debug/pe"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"regexp"
	"runtime/debug"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/mod/module"

	"github.com/anchore/syft/internal"
	"github.com/anchore/syft/internal/log"
	"github.com/anchore/syft/syft/artifact"
	"github.com/anchore/syft/syft/file"
	"github.com/anchore/syft/syft/internal/elfutil"
	"github.com/anchore/syft/syft/internal/unionreader"
	"github.com/anchore/syft/syft/pkg"
	"github.com/anchore/syft/syft/pkg/cataloger/generic"
)

const goArch = "GOARCH"

var (
	// errUnrecognizedFormat is returned when a given executable file doesn't
	// appear to be in a known format, or it breaks the rules of that format,
	// or when there are I/O errors reading the file.
	errUnrecognizedFormat = errors.New("unrecognized file format")
	// devel is used to recognize the current default version when a golang main distribution is built
	// https://github.com/golang/go/issues/29228 this issue has more details on the progress of being able to
	// inject the correct version into the main module of the build process

	knownBuildFlagPatterns = []*regexp.Regexp{
		regexp.MustCompile(`(?m)\.[a-zA-Z0-9]*([rR]elease)?([gG]it)?([bB]uild)?[vV]er(sion)?=(\S+/)*(?P<version>v?\d+.\d+.\d+[-\w]*(?:\.[-\w]+)*)`),
		regexp.MustCompile(`(?m)\.[a-zA-Z0-9]*([tT]ag)=(\S+/)*(?P<version>v?\d+.\d+.\d+[-\w]*(?:\.[-\w]+)*)`),
	}
)

const devel = "(devel)"

type goBinaryCataloger struct {
	licenseResolver   goLicenseResolver
	mainModuleVersion MainModuleVersionConfig
	symbolSelector    symbolSelector

	// stdlibSymbols holds the standard-library function symbols discovered per binary (keyed by the
	// binary's location), grouped by import path, populated during parsing and consumed by stdlibProcessor
	// when it builds the synthetic "stdlib" package. Guarded by stdlibSymbolsMu because parsers run
	// concurrently.
	stdlibSymbols   map[file.Coordinates]map[string][]string
	stdlibSymbolsMu sync.Mutex
}

func newGoBinaryCataloger(opts CatalogerConfig) *goBinaryCataloger {
	return &goBinaryCataloger{
		licenseResolver:   newGoLicenseResolver(binaryCatalogerName, opts),
		mainModuleVersion: opts.MainModuleVersion,
		symbolSelector:    newSymbolSelector(opts.CaptureSymbols, opts.CaptureSymbolsModules),
		stdlibSymbols:     make(map[file.Coordinates]map[string][]string),
	}
}

// recordStdlibSymbols merges the standard-library symbols discovered for a binary location (grouped by
// import path) so the stdlib processor can attach them to the synthetic stdlib package.
func (c *goBinaryCataloger) recordStdlibSymbols(coord file.Coordinates, symbols map[string][]string) {
	if len(symbols) == 0 {
		return
	}
	c.stdlibSymbolsMu.Lock()
	defer c.stdlibSymbolsMu.Unlock()
	existing := c.stdlibSymbols[coord]
	if existing == nil {
		existing = make(map[string][]string)
		c.stdlibSymbols[coord] = existing
	}
	for path, names := range symbols {
		merged := slices.Concat(existing[path], names)
		slices.Sort(merged)
		existing[path] = slices.Compact(merged)
	}
}

// stdlibSymbolsFor returns the standard-library symbols recorded for a binary location. It returns a deep
// copy so callers cannot alias (and later mutate or race on) the map's internal state.
func (c *goBinaryCataloger) stdlibSymbolsFor(coord file.Coordinates) map[string][]string {
	c.stdlibSymbolsMu.Lock()
	defer c.stdlibSymbolsMu.Unlock()
	return cloneSymbolGroups(c.stdlibSymbols[coord])
}

// cloneSymbolGroups returns a deep copy of a symbol group map (import path -> local symbol names), or nil
// when the input is empty.
func cloneSymbolGroups(groups map[string][]string) map[string][]string {
	if len(groups) == 0 {
		return nil
	}
	out := make(map[string][]string, len(groups))
	for path, names := range groups {
		out[path] = slices.Clone(names)
	}
	return out
}

// parseGoBinary catalogs packages found in the "buildinfo" section of a binary built by the go compiler.
func (c *goBinaryCataloger) parseGoBinary(ctx context.Context, resolver file.Resolver, _ *generic.Environment, reader file.LocationReadCloser) ([]pkg.Package, []artifact.Relationship, error) {
	var pkgs []pkg.Package

	unionReader, err := unionreader.GetUnionReader(reader.ReadCloser)
	if err != nil {
		return nil, nil, err
	}
	defer internal.CloseAndLogError(reader.ReadCloser, reader.FullNestedPath())

	mods, errs := scanFile(ctx, reader.Location, unionReader, c.symbolSelector.enabled())
	// scanFile hands back the reconstruction for each binary that turned out to be packed. The readers
	// below want it too, so ownership ends here and not inside the scan.
	defer func() {
		for _, mod := range mods {
			closeUnpacked(mod.unpacked)
		}
	}()

	var rels []artifact.Relationship
	for _, mod := range mods {
		var depPkgs []pkg.Package
		mainPkg, depPkgs := c.buildGoPkgInfo(ctx, resolver, reader.Location, mod, mod.arch, seekerFor(mod.unpacked, unionReader))
		if mainPkg != nil {
			rels = createModuleRelationships(*mainPkg, depPkgs)
			pkgs = append(pkgs, *mainPkg)
		}
		pkgs = append(pkgs, depPkgs...)
	}

	return pkgs, rels, errs
}

func createModuleRelationships(main pkg.Package, deps []pkg.Package) []artifact.Relationship {
	var relationships []artifact.Relationship

	for _, dep := range deps {
		relationships = append(relationships, artifact.Relationship{
			From: dep,
			To:   main,
			Type: artifact.DependencyOfRelationship,
		})
	}

	return relationships
}

// moduleEqual is used to deduplicate go modules especially the sub module may be identical to the main one
func moduleEqual(lhs, rhs *debug.Module) bool {
	if lhs == rhs {
		return true
	}
	if lhs == nil || rhs == nil {
		return false
	}

	if lhs.Path != rhs.Path ||
		lhs.Version != rhs.Version ||
		lhs.Sum != rhs.Sum {
		return false
	}

	return moduleEqual(lhs.Replace, rhs.Replace)
}

var emptyModule debug.Module
var moduleFromPartialPackageBuild = debug.Module{Path: "command-line-arguments"}

func (c *goBinaryCataloger) buildGoPkgInfo(ctx context.Context, resolver file.Resolver, location file.Location, mod *extendedBuildInfo, arch string, reader io.ReadSeeker) (*pkg.Package, []pkg.Package) {
	if mod == nil {
		return nil, nil
	}

	if missingMainModule(mod) {
		mod.Main = c.createMainModuleFromPath(mod)
	}

	symbolsByModule, stdlibSymbols := moduleSymbols(mod.symbols, &mod.Main, mod.Deps)
	c.recordStdlibSymbols(location.Coordinates, stdlibSymbols)

	// keep only the modules the selector covers; the main module goes through the same map, so this
	// incidentally decides the main module too (which is intended: it is treated like any dependency).
	// unselected modules fall out entirely, so the lookups below yield nil rather than an empty map.
	symbolsByModule = c.symbolSelector.filter(symbolsByModule)

	var pkgs []pkg.Package
	for _, dep := range mod.Deps {
		if dep == nil {
			continue
		}
		if moduleEqual(dep, &mod.Main) {
			continue
		}
		lics := c.licenseResolver.getLicenses(ctx, resolver, dep.Path, dep.Version)
		gover, experiments := getExperimentsFromVersion(mod.GoVersion)

		m := newBinaryMetadata(
			dep,
			mod.Main.Path,
			gover,
			arch,
			nil,
			mod.cryptoSettings,
			experiments,
			symbolsByModule[dep.Path],
		)

		p := c.newGoBinaryPackage(
			dep,
			m,
			lics,
			location.WithAnnotation(pkg.EvidenceAnnotationKey, pkg.PrimaryEvidenceAnnotation),
		)
		if pkg.IsValid(&p) {
			pkgs = append(pkgs, p)
		}
	}

	if mod.Main == emptyModule {
		return nil, pkgs
	}

	main := c.makeGoMainPackage(ctx, resolver, mod, arch, location, reader, symbolsByModule[mod.Main.Path])

	return &main, pkgs
}

func missingMainModule(mod *extendedBuildInfo) bool {
	if mod.Main == emptyModule && mod.Path != "" {
		return true
	}
	// special case: when invoking go build with a source file and not a package (directory) then you will
	// see "command-line-arguments" as the main module path... even though that's not the main module. In this
	// circumstance, we should treat the main module as missing and search for it within the dependencies.
	return mod.Main == moduleFromPartialPackageBuild
}

func (c *goBinaryCataloger) makeGoMainPackage(ctx context.Context, resolver file.Resolver, mod *extendedBuildInfo, arch string, location file.Location, reader io.ReadSeeker, symbols map[string][]string) pkg.Package {
	gbs := getBuildSettings(mod.Settings)
	lics := c.licenseResolver.getLicenses(ctx, resolver, mod.Main.Path, mod.Main.Version)
	gover, experiments := getExperimentsFromVersion(mod.GoVersion)

	m := newBinaryMetadata(
		&mod.Main,
		mod.Main.Path,
		gover,
		arch,
		gbs,
		mod.cryptoSettings,
		experiments,
		symbols,
	)

	if mod.Main.Version == devel {
		version := c.findMainModuleVersion(&m, gbs, reader)

		if version != "" {
			// make sure version is prefixed with v as some build systems parsed
			// during `findMainModuleVersion` can include incomplete semver
			// vx.x.x is correct
			version = ensurePrefix(version, "v")
		}
		mod.Main.Version = version
	}

	main := c.newGoBinaryPackage(
		&mod.Main,
		m,
		lics,
		location.WithAnnotation(pkg.EvidenceAnnotationKey, pkg.PrimaryEvidenceAnnotation),
	)

	return main
}

// this is checking for (.L)? because at least one binary seems to have \xA0L preceding the version string, but for some reason
// this is unable to be matched by the regex here as \x00\xA0L;
// the only thing that seems to work is to just look for version strings following both \x00 and \x00.L for now
var semverPattern = regexp.MustCompile(`(\x00|\x{FFFD})(.L)?(?P<version>v?(\d+\.\d+\.\d+[-\w]*[+\w]*))\x00`)

func (c *goBinaryCataloger) findMainModuleVersion(metadata *pkg.GolangBinaryBuildinfoEntry, gbs pkg.KeyValues, reader io.ReadSeeker) string {
	vcsVersion, hasVersion := gbs.Get("vcs.revision")
	timestamp, hasTimestamp := gbs.Get("vcs.time")

	var ldflags, majorVersion, fullVersion string
	if c.mainModuleVersion.FromLDFlags && metadata != nil {
		// we've found a specific version from the ldflags! use it as the version.
		// why not combine that with the pseudo version (e.g. v1.2.3-0.20210101000000-abcdef123456)?
		// short answer: we're assuming that if a specific semver was provided in the ldflags that
		// there is a matching vcs tag to match that could be referenced. This assumption could
		// be incorrect in terms of the go.mod contents, but is not incorrect in terms of the logical
		// version of the package.
		ldflags, _ = metadata.BuildSettings.Get("-ldflags")

		majorVersion, fullVersion = extractVersionFromLDFlags(ldflags, metadata.MainModule)
		if fullVersion != "" {
			return fullVersion
		}
	}

	// guess the version from pattern matching in the binary (can result in false positives)
	if c.mainModuleVersion.FromContents {
		_, err := reader.Seek(0, io.SeekStart)
		if err != nil {
			log.WithFields("error", err).Trace("unable to seek to start of go binary reader")
		} else {
			if v := extractVersionFromContents(reader); v != "" {
				return v
			}
		}
	}

	// fallback to using the go standard pseudo v0.0.0 version
	if c.mainModuleVersion.FromBuildSettings && hasVersion && hasTimestamp {
		version := vcsVersion
		//NOTE: err is ignored, because if parsing fails
		// we still use the empty Time{} struct to generate an empty date, like 00010101000000
		// for consistency with the pseudo-version format: https://go.dev/ref/mod#pseudo-versions
		ts, _ := time.Parse(time.RFC3339, timestamp)
		if len(vcsVersion) >= 12 {
			version = vcsVersion[:12]
		}

		return module.PseudoVersion(majorVersion, fullVersion, ts, version)
	}

	return ""
}

func extractVersionFromContents(reader io.Reader) string {
	matchMetadata, err := internal.MatchNamedCaptureGroupsFromReader(semverPattern, reader)
	if err != nil {
		log.WithFields("error", err).Trace("unable to extract version from go binary reader")
		return ""
	}

	version, ok := matchMetadata["version"]
	if ok {
		return version
	}
	return ""
}

func compileLDFlagsVersionPattern(mainModule string, pattern *regexp.Regexp) *regexp.Regexp {
	modulePrefix := `[^\s"'=]*/[^\s"'=]*`
	if mainModule != "" {
		modulePrefix = fmt.Sprintf(`%s(?:/[^\s"'=]*)?`, regexp.QuoteMeta(mainModule))
	}

	return regexp.MustCompile(fmt.Sprintf(`(?:^|[\s"'=])(?P<pkg>main|%s)%s`, modulePrefix, pattern.String()))
}

func extractVersionFromLDFlags(ldflags string, mainModule string) (majorVersion string, fullVersion string) {
	if ldflags == "" {
		return "", ""
	}

	for _, pattern := range knownBuildFlagPatterns {
		newPattern := compileLDFlagsVersionPattern(mainModule, pattern)
		groups := internal.MatchNamedCaptureGroups(newPattern, ldflags)
		v, ok := groups["version"]

		if !ok {
			continue
		}

		fullVersion = v
		if !strings.HasPrefix(v, "v") {
			fullVersion = fmt.Sprintf("v%s", v)
		}
		components := strings.Split(v, ".")

		if len(components) == 0 {
			continue
		}

		majorVersion = strings.TrimPrefix(components[0], "v")
		return majorVersion, fullVersion
	}

	return "", ""
}

func getGOARCH(settings []debug.BuildSetting) string {
	return getBuildSetting(settings, goArch)
}

func getBuildSetting(settings []debug.BuildSetting, key string) string {
	for _, s := range settings {
		if s.Key == key {
			return s.Value
		}
	}

	return ""
}

func getGOARCHFromBin(r io.ReaderAt) (string, error) {
	// Read the first bytes of the file to identify the format, then delegate to
	// a format-specific function to load segment and section headers.
	ident := make([]byte, 16)
	if n, err := r.ReadAt(ident, 0); n < len(ident) || err != nil {
		return "", fmt.Errorf("unrecognized file format: %w", err)
	}

	var arch string
	switch {
	case bytes.HasPrefix(ident, []byte("\x7FELF")):
		f, err := elfutil.NewFile(r)
		if err != nil {
			return "", fmt.Errorf("unrecognized file format: %w", err)
		}
		arch = f.Machine.String()
	case bytes.HasPrefix(ident, []byte("MZ")):
		f, err := pe.NewFile(r)
		if err != nil {
			return "", fmt.Errorf("unrecognized file format: %w", err)
		}
		arch = fmt.Sprintf("%d", f.Machine)
	case bytes.HasPrefix(ident, []byte("\xFE\xED\xFA")) || bytes.HasPrefix(ident[1:], []byte("\xFA\xED\xFE")):
		f, err := macho.NewFile(r)
		if err != nil {
			return "", fmt.Errorf("unrecognized file format: %w", err)
		}
		arch = f.Cpu.String()
	case bytes.HasPrefix(ident, []byte{0x01, 0xDF}) || bytes.HasPrefix(ident, []byte{0x01, 0xF7}):
		// XCOFF's target machine *is* the magic we just matched on (0737 / 0767), so there is nothing to
		// parse: a full XCOFF walk would read the string table, every symbol and every relocation only to
		// hand back these two bytes. Reading them directly also keeps stripped binaries working, which a
		// walk does not since it needs a symbol table to get that far.
		arch = strconv.Itoa(int(binary.BigEndian.Uint16(ident[:2])))
	default:
		return "", errUnrecognizedFormat
	}

	arch = strings.Replace(arch, "EM_", "", 1)
	arch = strings.Replace(arch, "Cpu", "", 1)
	arch = strings.ToLower(arch)

	return arch, nil
}

func getBuildSettings(settings []debug.BuildSetting) pkg.KeyValues {
	m := make(pkg.KeyValues, 0)
	for _, s := range settings {
		m = append(m, pkg.KeyValue{
			Key:   s.Key,
			Value: s.Value,
		})
	}
	return m
}

func getExperimentsFromVersion(version string) (string, []string) {
	// See: https://github.com/anchore/grype/issues/1851
	var experiments []string
	version, rest, ok := strings.Cut(version, " ")
	if ok {
		// Assume they may add more non-version chunks in the future, so only look for "X:".
		for chunk := range strings.SplitSeq(rest, " ") {
			if strings.HasPrefix(rest, "X:") {
				csv := strings.TrimPrefix(chunk, "X:")
				experiments = append(experiments, strings.Split(csv, ",")...)
			}
		}
	}

	return version, experiments
}

func (c *goBinaryCataloger) createMainModuleFromPath(existing *extendedBuildInfo) debug.Module {
	// search for a main module candidate within the dependencies
	var mainModuleCandidates []debug.Module
	var usedIndex int
	for i, dep := range existing.Deps {
		if dep == nil {
			continue
		}

		if dep.Version == devel {
			usedIndex = i
			mainModuleCandidates = append(mainModuleCandidates, *dep)
		}
	}
	if len(mainModuleCandidates) == 1 {
		// we need to prune the dependency from module list
		existing.Deps = slices.Delete(existing.Deps, usedIndex, usedIndex+1)
		return mainModuleCandidates[0]
	}

	// When buildinfo only records the main package path (for example GOPATH / GO111MODULE=off
	// builds where Main is empty), a version injected via -ldflags often targets a sibling
	// package under the module root (e.g. main package "github.com/docker/cli/cmd/docker" with
	// "-X github.com/docker/cli/cli/version.Version=29.9.3"). Infer the enclosing module root
	// when -ldflags parsing is enabled and confirms it.
	mainPath := existing.Path
	if c.mainModuleVersion.FromLDFlags {
		mainPath = inferMainModulePathFromLDFlags(existing.Path, existing.Settings, existing.Deps)
	}

	// otherwise craft a main module from the path (a bit of a cop out, but allows us to have a main module)
	return debug.Module{
		Path:    mainPath,
		Version: devel,
	}
}

func inferMainModulePathFromLDFlags(pkgPath string, settings []debug.BuildSetting, deps []*debug.Module) string {
	ldflags := getBuildSetting(settings, "-ldflags")
	if pkgPath == "" || ldflags == "" {
		return pkgPath
	}

	parts := strings.Split(pkgPath, "/")
	minSegments := minModuleRootSegments(parts)
	if minSegments == 0 {
		return pkgPath
	}

	// Do not walk out of a vendored dependency into the enclosing repository or a bare host/org.
	if vendorIdx := lastIndexFrom(parts, "vendor", minSegments); vendorIdx >= 0 {
		vendoredMin := minModuleRootSegments(parts[vendorIdx+1:])
		if vendoredMin == 0 {
			return pkgPath
		}
		minSegments = vendorIdx + 1 + vendoredMin
	}
	if len(parts) <= minSegments {
		return pkgPath
	}

	// Scan ldflags once against the widest allowed module root rather than per ancestor segment.
	matchedPkgs := matchedVersionPackagesInLDFlags(ldflags, strings.Join(parts[:minSegments], "/"))
	if len(matchedPkgs) == 0 || matchesPackageOrMain(matchedPkgs, pkgPath) {
		return pkgPath
	}

	// Ignore version flags targeting packages owned by existing dependencies.
	matchedPkgs = excludeDepOwnedPackages(matchedPkgs, deps)
	if len(matchedPkgs) == 0 {
		return pkgPath
	}

	for i := len(parts) - 1; i >= minSegments; i-- {
		candidate := strings.Join(parts[:i], "/")
		if hasDepWithPath(deps, candidate) {
			return pkgPath
		}
		if isSkippedModulePrefix(parts, minSegments, i) || !matchesPackagePath(matchedPkgs, candidate) {
			continue
		}
		return candidate
	}

	return pkgPath
}

func matchedVersionPackagesInLDFlags(ldflags, minRoot string) []string {
	var pkgs []string
	for _, pattern := range knownBuildFlagPatterns {
		re := compileLDFlagsVersionPattern(minRoot, pattern)
		pkgIdx := re.SubexpIndex("pkg")
		verIdx := re.SubexpIndex("version")
		for _, match := range re.FindAllStringSubmatch(ldflags, -1) {
			if match[verIdx] != "" {
				pkgs = append(pkgs, match[pkgIdx])
			}
		}
	}

	return pkgs
}

func matchesPackageOrMain(matchedPkgs []string, pkgPath string) bool {
	if slices.Contains(matchedPkgs, mainPackage) {
		return true
	}

	return matchesPackagePath(matchedPkgs, pkgPath)
}

func matchesPackagePath(matchedPkgs []string, candidate string) bool {
	for _, p := range matchedPkgs {
		if isPathWithinModule(p, candidate) {
			return true
		}
	}

	return false
}

func excludeDepOwnedPackages(pkgs []string, deps []*debug.Module) []string {
	if len(deps) == 0 {
		return pkgs
	}
	var filtered []string
	for _, p := range pkgs {
		if !isOwnedByDep(p, deps) {
			filtered = append(filtered, p)
		}
	}

	return filtered
}

func isOwnedByDep(pkgPath string, deps []*debug.Module) bool {
	for _, dep := range deps {
		if dep == nil {
			continue
		}
		if isPathWithinModule(pkgPath, dep.Path) {
			return true
		}
		if dep.Replace != nil && !strings.HasPrefix(dep.Replace.Path, ".") && !strings.HasPrefix(dep.Replace.Path, "/") && isPathWithinModule(pkgPath, dep.Replace.Path) {
			return true
		}
	}

	return false
}

func isPathWithinModule(pkgPath, modPath string) bool {
	return modPath != "" && (pkgPath == modPath || strings.HasPrefix(pkgPath, modPath+"/"))
}

// minModuleRootSegments returns the minimum number of slash-separated path segments required for a
// valid Go module root under the path's host, or 0 when the path is not a valid domain-qualified path.
func minModuleRootSegments(parts []string) int {
	if !isValidDomainModulePath(parts) {
		return 0
	}

	switch strings.ToLower(parts[0]) {
	case "github.com", "gitlab.com", "bitbucket.org", "codeberg.org", "gitea.com", "git.sr.ht", "sr.ht":
		return 3
	case "dev.azure.com":
		if len(parts) >= 4 && parts[3] == "_git" {
			return 5
		}
		return 4
	case "golang.org":
		if parts[1] == "x" {
			return 3
		}
		return 2
	case "gopkg.in":
		// gopkg.in/pkg.vN has 2 segments; gopkg.in/user/pkg.vN has 3 segments
		if strings.Contains(parts[1], ".") {
			return 2
		}
		return 3
	default:
		return 2
	}
}

func isValidDomainModulePath(parts []string) bool {
	if len(parts) < 2 {
		return false
	}
	host := parts[0]
	if !strings.Contains(host, ".") || strings.HasPrefix(host, ".") || strings.HasSuffix(host, ".") || strings.Contains(host, "..") {
		return false
	}
	for _, p := range parts {
		if p == "" || p == "." || p == ".." || strings.ContainsAny(p, " \t\n\r\"'=") {
			return false
		}
	}

	return true
}

func isSkippedModulePrefix(parts []string, minSegments, end int) bool {
	// "cmd" is only skipped as a trailing segment (cmd/<tool> can be a submodule root),
	// whereas "internal" is never a valid module root or parent of one inside a repository.
	if parts[end-1] == "cmd" && end-1 >= minSegments {
		return true
	}

	return slices.Contains(parts[minSegments:end], "internal")
}

func lastIndexFrom(parts []string, target string, start int) int {
	for i := len(parts) - 1; i >= start; i-- {
		if parts[i] == target {
			return i
		}
	}

	return -1
}

func hasDepWithPath(deps []*debug.Module, path string) bool {
	for _, dep := range deps {
		if dep == nil {
			continue
		}
		if dep.Path == path {
			return true
		}
		if dep.Replace != nil && !strings.HasPrefix(dep.Replace.Path, ".") && !strings.HasPrefix(dep.Replace.Path, "/") && dep.Replace.Path == path {
			return true
		}
	}

	return false
}

func ensurePrefix(s, prefix string) string {
	if !strings.HasPrefix(s, prefix) {
		return prefix + s
	}
	return s
}
