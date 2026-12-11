package task

import (
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
	"path"
	"runtime/debug"
	"slices"
	"strings"
	"time"

	"github.com/dustin/go-humanize"

	"github.com/anchore/syft/internal"
	"github.com/anchore/syft/internal/archive"
	"github.com/anchore/syft/internal/bus"
	"github.com/anchore/syft/internal/log"
	"github.com/anchore/syft/internal/mimetype"
	"github.com/anchore/syft/internal/sbomsync"
	"github.com/anchore/syft/internal/unknown"
	"github.com/anchore/syft/syft/artifact"
	"github.com/anchore/syft/syft/cataloging"
	"github.com/anchore/syft/syft/cataloging/pkgcataloging"
	"github.com/anchore/syft/syft/event/monitor"
	"github.com/anchore/syft/syft/file"
	"github.com/anchore/syft/syft/pkg"
	"github.com/anchore/syft/syft/sbom"
)

const ArchiveCatalogerTaskName = "archive-cataloger"

// ArchiveCatalogerOption configures optional behavior on NewArchiveCatalogerTask.
type ArchiveCatalogerOption func(*archiveCataloger)

// WithIncludeRootFiles instructs the archive cataloger to also probe root-level files at depth 0 as
// non-sniffed archive candidates. Used for single-file sources so extensionless or self-extracting
// executables with an appended zip payload are discovered without probing every file in a directory
// or container image.
func WithIncludeRootFiles() ArchiveCatalogerOption {
	return func(c *archiveCataloger) {
		c.includeRootFiles = true
	}
}

// WithNestedZipExtensions restricts archive extraction to zip archives at all depths (including
// depth 0) and further restricts nested expansion at depth > 0 to files whose extension
// (case-insensitive) is in exts (e.g. ".jar", ".war"). Non-zip formats (such as tar or compressed
// tar disguised with an allowed extension, symlink, or TOCTOU swap) are refused. An empty map
// fails closed and expands no nested archives at depth > 0. Used when single-file zip cataloging
// is auto-enabled at MaxDepth == 0 so direct Java archives inside the zip are cataloged without
// unexpectedly decompressing unindexed archives (such as .tar.gz) when MaxDepth was not set.
func WithNestedZipExtensions(exts map[string]struct{}) ArchiveCatalogerOption {
	return func(c *archiveCataloger) {
		c.restrictNestedZipExts = true
		normalized := make(map[string]struct{}, len(exts))
		for ext := range exts {
			normalized[strings.ToLower(ext)] = struct{}{}
		}
		c.nestedZipExts = normalized
	}
}

// NewArchiveCatalogerTask returns a task that extracts every archive it finds, runs the same tasks
// against the archive's contents as a standalone filesystem, and records
// CONTAINS relationships from the archive to the packages found directly inside it. It recurses into the archives
// it extracts up to cfg.MaxDepth; the task drops itself from the tasks so that is the only recursion.
//
// Each archive is handled as the scan root is: pkgTasks, then the archives nested in it, then fileTasks,
// which see the packages found in the nested archives (see Traversal.PackageFiles).
//
// The task is the authority on which archives were not cataloged and why; with
// unknowns.IncludeUnexpandedArchives it also reports archives in formats it does not extract.
//
// exclusions are the scan's exclusion patterns, applied inside each archive. Returns nil when archive
// cataloging is disabled (MaxDepth == 0; negative or beyond archive.MaxDepth means as deep as archive.MaxDepth).
func NewArchiveCatalogerTask(cfg cataloging.ArchiveSearchConfig, unknowns cataloging.UnknownsConfig, pkgTasks, fileTasks []Task, exclusions []string, opts ...ArchiveCatalogerOption) Task {
	return newArchiveCatalogerTask(cfg.MaxDepth, archiveLimits(cfg), unknowns.IncludeUnexpandedArchives, pkgTasks, fileTasks, exclusions, opts...)
}

func archiveLimits(cfg cataloging.ArchiveSearchConfig) archive.Limits {
	return archive.Limits{MaxMemoryBytes: cfg.MaxMemoryBytes, MaxDiskBytes: cfg.MaxDiskBytes}
}

func newArchiveCatalogerTask(maxDepth int, limits archive.Limits, reportUnsupportedUnknowns bool, pkgTasks, fileTasks []Task, exclusions []string, opts ...ArchiveCatalogerOption) Task {
	if maxDepth == 0 {
		return nil
	}
	pkgTasks, fileTasks = withoutArchiveCataloger(pkgTasks), withoutArchiveCataloger(fileTasks)
	if len(pkgTasks)+len(fileTasks) == 0 {
		return nil
	}

	fn := func(ctx context.Context, resolver file.Resolver, builder sbomsync.Builder) error {
		// catalogers run once per archive, and each must report into the one progress row it owns
		ctx = bus.WithCatalogerTaskRegistry(ctx)

		c := &archiveCataloger{
			maxDepth:                  maxDepth,
			reportUnsupportedUnknowns: reportUnsupportedUnknowns,
			pkgTasks:                  pkgTasks,
			fileTasks:                 fileTasks,
			limiter:                   archive.NewLimiter(limits),
			exclusions:                archive.NewExclusions(exclusions),
			progress:                  bus.StartCatalogerTask(ctx, archiveCatalogerProgressInfo(), -1, ""),
		}
		for _, opt := range opts {
			if opt != nil {
				opt(c)
			}
		}
		err := c.catalog(ctx, resolver, 0, builder)
		c.progress.AtomicStage.Set(fmt.Sprintf("%s archives", humanize.Comma(c.progress.Current())))
		c.progress.SetCompleted()
		c.logStats()
		return err
	}
	return NewTask(ArchiveCatalogerTaskName, fn, pkgcataloging.PackageTag, "archive")
}

func archiveCatalogerProgressInfo() monitor.GenericTask {
	return monitor.GenericTask{
		Title: monitor.Title{
			Default: "Archives",
		},
		ID:       ArchiveCatalogerTaskName,
		ParentID: monitor.TopLevelCatalogingTaskID,
	}
}

func withoutArchiveCataloger(tasks []Task) []Task {
	var out []Task
	for _, t := range tasks {
		if t == nil || t.Name() == ArchiveCatalogerTaskName {
			continue
		}
		out = append(out, t)
	}
	return out
}

type archiveCataloger struct {
	maxDepth                  int
	reportUnsupportedUnknowns bool
	includeRootFiles          bool
	restrictNestedZipExts     bool
	nestedZipExts             map[string]struct{}
	pkgTasks                  []Task
	fileTasks                 []Task
	limiter                   *archive.Limiter
	exclusions                archive.Exclusions

	// progress is the one row for the whole walk: its count is how many archives have been entered
	progress *monitor.TaskProgress

	// ancestors are the digests of the archives the walk is currently inside. The walk is depth-first
	// and sequential, so this is a stack.
	ancestors []file.Digest

	// the archive that spent the longest on its own extraction and cataloging, excluding nested archives
	slowest     time.Duration
	slowestPath string
}

// logStats reports what the walk cost, once. The peaks are the most held against each limit at any
// one moment, comparable to the configured bounds.
func (c *archiveCataloger) logStats() {
	peakMemory, peakDisk := c.limiter.Peak()
	fields := []any{
		"archives", c.progress.Current(),
		"peak-memory", humanize.Bytes(uint64(peakMemory)),
		"peak-disk", humanize.Bytes(uint64(peakDisk)),
	}
	if c.slowestPath != "" {
		fields = append(fields, "slowest", c.slowestPath, "slowest-took", c.slowest.Round(time.Millisecond))
	}
	log.WithFields(fields...).Info("nested archive cataloging complete")
}

// catalog processes every archive in the resolver, recursing into each up to maxDepth.
func (c *archiveCataloger) catalog(ctx context.Context, resolver file.Resolver, depth int, builder sbomsync.Builder) error {
	return c.catalogCandidates(ctx, resolver, c.discoverArchives(resolver, depth), depth, builder)
}

func (c *archiveCataloger) catalogCandidates(ctx context.Context, resolver file.Resolver, candidates []archiveCandidate, depth int, builder sbomsync.Builder) error {
	maxDepth := c.maxDepth
	// a deeper scan would write chains no decoder accepts back
	if maxDepth < 0 || maxDepth > archive.MaxDepth {
		maxDepth = archive.MaxDepth
	}
	if depth >= maxDepth {
		// java's own recursion is off while this task runs, so an archive left here is otherwise lost
		// without a trace
		for _, candidate := range candidates {
			if c.skipDisallowedNested(candidate, depth, builder) {
				continue
			}
			if candidate.sniffedAsArchive {
				recordArchiveUnknown(builder, candidate.location.Coordinates, "nested archive not cataloged: the nested archive depth limit was reached")
			}
		}
		return nil
	}
	var errs error
	for _, candidate := range candidates {
		if err := ctx.Err(); err != nil {
			return err
		}
		if c.skipDisallowedNested(candidate, depth, builder) {
			continue
		}
		if err := c.processArchive(ctx, resolver, candidate, depth, builder); err != nil {
			errs = unknown.Append(errs, candidate.location, err)
		}
	}
	return errs
}

func (c *archiveCataloger) skipDisallowedNested(candidate archiveCandidate, depth int, builder sbomsync.Builder) bool {
	if depth == 0 || !c.restrictNestedZipExts || c.allowsNestedExtension(candidate.location) {
		return false
	}
	if candidate.sniffedAsArchive && c.reportUnsupportedUnknowns {
		recordArchiveUnknown(builder, candidate.location.Coordinates, "nested archive not cataloged: nested archive cataloging is disabled")
	}
	return true
}

func (c *archiveCataloger) allowsNestedExtension(loc file.Location) bool {
	name := loc.AccessPath
	if name == "" {
		name = loc.FullNestedPath()
	}
	_, ok := c.nestedZipExts[strings.ToLower(path.Ext(name))]
	return ok
}

// processArchive processes the given candidate archive, catching panics
//
//nolint:funlen
func (c *archiveCataloger) processArchive(ctx context.Context, parentResolver file.Resolver, candidate archiveCandidate, depth int, builder sbomsync.Builder) (err error) {
	// the decoders run on untrusted bytes; a panic in one costs this archive, not the scan
	defer func() {
		if r := recover(); r != nil {
			// the stack goes to the log, not the reason: the reason lands in the published SBOM's unknowns
			log.WithFields("path", candidate.location.FullNestedPath()).Debugf("archive cataloging panic stack:\n%s", debug.Stack())
			err = fmt.Errorf("panic while cataloging archive: %v", r)
		}
	}()

	location := candidate.location
	content, err := parentResolver.FileContentsByLocation(location)
	if err != nil {
		return err
	}
	defer internal.CloseAndLogError(content, location.FullNestedPath())

	var archiveContent io.Reader = content
	if !candidate.sniffedAsArchive {
		var mayHide bool
		if archiveContent, mayHide = archive.MayHideAnAppendedArchive(content); !mayHide {
			return nil
		}
	}

	started := time.Now()

	if depth == 0 {
		// one budget for this archive and everything nested in it, however deep
		ctx = archive.WithBudget(ctx, archive.NewBudget(archiveTreeBudget(parentResolver, location)))
	}

	// extracted files keep the real path and filesystem ID of the outermost archive; the chain of entries
	// to each is carried as its archive path. The chain names real paths, not the link the archive was
	// reached by, so it is stable and joins to the archive's package location by prefix.
	traversal := &archive.Traversal{Location: location, Parent: archive.TraversalFromContext(ctx)}
	archivePath := location.FullNestedPath()
	var extractOpts []archive.ExtractOption
	if c.restrictNestedZipExts {
		extractOpts = append(extractOpts, archive.WithZipOnly())
	}
	extracted, err := archive.Extract(ctx, archiveContent, location.Coordinates, c.limiter, c.exclusions, extractOpts...)
	if errors.Is(err, archive.ErrNonZipFormat) {
		if candidate.sniffedAsArchive && c.reportUnsupportedUnknowns {
			recordArchiveUnknown(builder, location.Coordinates, "nested archive not cataloged: nested archive cataloging is disabled")
		}
		return nil
	}
	if errors.Is(err, archive.ErrInvalidZipFormat) && !candidate.sniffedAsArchive {
		log.WithFields("archive", archivePath, "error", err).Trace("non-sniffed candidate is not a valid zip; skipping")
		return nil
	}
	if errors.Is(err, archive.ErrUnsupportedFormat) {
		if c.reportUnsupportedUnknowns {
			recordArchiveUnknown(builder, location.Coordinates, "archive not cataloged: "+err.Error())
		}
		return nil
	}
	if errors.Is(err, archive.ErrDiskLimitReached) {
		// nothing is released while this archive waits, so skip it rather than block the scan
		recordArchiveUnknown(builder, location.Coordinates, "archive skipped: its content would exceed the disk limit")
		return nil
	}
	if errors.Is(err, archive.ErrBudgetSpent) {
		recordArchiveUnknown(builder, location.Coordinates, "archive skipped: its content would exceed the decompression budget")
		return nil
	}
	if err != nil {
		return err
	}
	if extracted == nil {
		// a format with no extractor, or a candidate whose head only looked like an appended archive.
		// Logged rather than returned: an image can hold thousands of these
		log.WithFields("archive", archivePath, "sniffed-as-archive", candidate.sniffedAsArchive).
			Trace("no extractor could read this candidate; skipping")
		return nil
	}
	defer extracted.Cleanup()

	// an archive whose bytes match one it is nested in (a zip quine) would recurse forever
	if c.isAncestor(extracted.Digests) {
		recordArchiveUnknown(builder, location.Coordinates, "archive not cataloged: it is identical to an archive that contains it")
		return nil
	}
	c.ancestors = append(c.ancestors, extracted.Digests...)
	defer func() { c.ancestors = c.ancestors[:len(c.ancestors)-len(extracted.Digests)] }()

	if extracted.Truncated != nil {
		recordArchiveUnknown(builder, location.Coordinates, "archive cataloged from part of its contents: "+extracted.Truncated.Error())
	}

	traversal.Digests = extracted.Digests
	ctx = archive.WithTraversal(ctx, traversal)

	c.progress.Increment()

	// everything found in this archive and the archives nested in it, merged into the parent's SBOM once complete
	found := &sbom.SBOM{Artifacts: sbom.Artifacts{Packages: pkg.NewCollection()}}
	foundBuilder := sbomsync.NewBuilder(found)
	runArchiveTasks(ctx, c.pkgTasks, extracted, location.Coordinates, foundBuilder)
	direct := found.Artifacts.Packages.Sorted()
	traversal.Packages = packagesAt(direct, location.Coordinates)

	// self time excludes descending, so a containing archive is not charged for what it contains
	selfTime := time.Since(started)

	// as at the scan root, nested archives are cataloged before this archive's files, so the packages
	// describing them (located in this archive) select their files here
	errs := c.catalogCandidates(ctx, extracted, c.discoverArchives(extracted, depth+1), depth+1, foundBuilder)

	started = time.Now()
	runArchiveTasks(ctx, c.fileTasks, extracted, location.Coordinates, foundBuilder)
	// the files within it are related once the scan has decided which it describes (see NewArchiveContainsTask)
	for _, p := range direct {
		found.Relationships = append(found.Relationships, artifact.Relationship{From: location.Coordinates, To: p, Type: artifact.ContainsRelationship})
	}
	mergeArchiveResults(found, builder)
	c.progress.AtomicStage.Set(humanize.Comma(c.progress.Current()) + " archives (" + archivePath + ")")

	if took := selfTime + time.Since(started); took > c.slowest {
		c.slowest, c.slowestPath = took, archivePath
	}

	return errs
}

// a top-level archive and everything nested in it may decompress to archiveTreeRatio times its size, or
// archiveTreeFloorBytes if that is more. Real trees (a war of jars, a layer of tarballs) expand a few
// times over; a recursive bomb expands by orders of magnitude at every level.
var (
	archiveTreeRatio      int64 = 100
	archiveTreeFloorBytes int64 = 1 << 30
)

func archiveTreeBudget(resolver file.Resolver, location file.Location) int64 {
	var size int64
	if m, err := resolver.FileMetadataByLocation(location); err == nil && m.FileInfo != nil {
		size = m.Size()
	}
	return max(archiveTreeRatio*size, archiveTreeFloorBytes)
}

func (c *archiveCataloger) isAncestor(digests []file.Digest) bool {
	for _, d := range digests {
		if slices.Contains(c.ancestors, d) {
			return true
		}
	}
	return false
}

// packagesAt returns the packages located at the given coordinates, i.e. those describing the file there.
func packagesAt(pkgs []pkg.Package, coordinates file.Coordinates) []pkg.Package {
	var out []pkg.Package
	for _, p := range pkgs {
		if locatedAt(p, coordinates) {
			out = append(out, p)
		}
	}
	return out
}

// locatedAt reports whether one of p's locations is at the given coordinates.
func locatedAt(p pkg.Package, coordinates file.Coordinates) bool {
	for _, l := range p.Locations.ToUnorderedSlice() {
		if l.Coordinates == coordinates {
			return true
		}
	}
	return false
}

func recordArchiveUnknown(builder sbomsync.Builder, coordinates file.Coordinates, reason string) {
	appendUnknowns(builder, ArchiveCatalogerTaskName, []unknown.CoordinateError{{Coordinates: coordinates, Reason: errors.New(reason)}})
}

// runArchiveTasks runs each task against the archive's contents.
//
// Failures are recorded as RunTask records them at the top level: errors carrying coordinates keep
// them, anything else is attributed to the archive. A failure never fails the archive or the scan.
func runArchiveTasks(ctx context.Context, tasks []Task, resolver file.Resolver, archiveCoordinates file.Coordinates, builder sbomsync.Builder) {
	for _, t := range tasks {
		err := runSubTaskSafely(ctx, t, resolver, builder)
		if err == nil {
			continue
		}
		log.WithFields("task", t.Name(), "error", err).Trace("archive sub-cataloger task reported an error")

		unknowns, remaining := unknown.ExtractCoordinateErrors(err)
		if remaining != nil {
			unknowns = append(unknowns, unknown.CoordinateError{Coordinates: archiveCoordinates, Reason: remaining})
		}
		appendUnknowns(builder, t.Name(), unknowns)
	}
}

// runSubTaskSafely is runTaskSafely without the task name in a panic's error, since appendUnknowns
// already prefixes it.
func runSubTaskSafely(ctx context.Context, t Task, resolver file.Resolver, builder sbomsync.Builder) (err error) {
	defer func() {
		if r := recover(); r != nil {
			log.WithFields("task", t.Name()).Debugf("archive sub-cataloger task panic stack:\n%s", debug.Stack())
			err = fmt.Errorf("panic: %v", r)
		}
	}()
	return t.Execute(ctx, resolver, builder)
}

// archiveCandidate is one file the walk will try to open.
type archiveCandidate struct {
	location file.Location

	// sniffedAsArchive is true when the file's content types it as an archive. Such a file that cannot
	// be extracted is a broken archive and is reported; a file that is a candidate only by name or root
	// probing is passed over silently if it does not carry a valid appended zip.
	sniffedAsArchive bool
}

// zipArchiveGlobs find files named like zip archives whose content did not sniff as one, such as a
// Spring Boot executable jar: a launcher script with a zip appended. The name only decides what gets
// opened; the end-of-central-directory record decides whether it is an archive.
//
// Globs rather than a MIME lookup, because asking for every executable, script and unrecognized file
// returned thousands of locations that were all discarded.
var zipArchiveGlobs = []string{
	"**/*.jar", "**/*.war", "**/*.ear", "**/*.par", "**/*.sar", "**/*.nar", "**/*.kar",
	"**/*.hpi", "**/*.jpi", "**/*.far", "**/*.rar", "**/*.zip", "**/*.apk", "**/*.aar",
	"**/*.egg", "**/*.whl", "**/*.lpkg", "**/*.zap", "**/*.exe",
}

var archiveMIMETypes = slices.Sorted(slices.Values(mimetype.ArchiveMIMETypeSet.List()))

// discoverArchives returns every file worth opening: those whose content is an archive, plus those
// named like a zip whose tail may still hold one. When includeRootFiles is enabled at depth 0
// (single-file sources), root files are also added as non-sniffed candidates so extensionless
// self-extracting binaries are probed.
func (c *archiveCataloger) discoverArchives(resolver file.Resolver, depth int) []archiveCandidate {
	archives, err := resolver.FilesByMIMEType(archiveMIMETypes...)
	if err != nil {
		log.WithFields("error", err).Debug("unable to list archive files for recursive cataloging")
		return nil
	}

	var candidates []archiveCandidate
	seen := map[file.Coordinates]int{}
	for _, loc := range archives {
		seen[loc.Coordinates] = len(candidates)
		candidates = append(candidates, archiveCandidate{location: loc, sniffedAsArchive: true})
	}

	namedLikeZips, err := resolver.FilesByGlob(zipArchiveGlobs...)
	if err != nil {
		log.WithFields("error", err).Debug("unable to list files that may carry an appended archive")
	} else {
		for _, loc := range namedLikeZips {
			if i, dup := seen[loc.Coordinates]; dup {
				// a MIME hit is the bare real path; the name it is reached by (a link such as
				// lib/dep.jar -> ../store/3f9a1c) is what name-based catalogers like java key off
				if prev := candidates[i].location; prev.AccessPath == "" || prev.AccessPath == prev.FullNestedPath() {
					candidates[i].location = loc
				}
				continue
			}
			seen[loc.Coordinates] = len(candidates)
			candidates = append(candidates, archiveCandidate{location: loc})
		}
	}

	if c.includeRootFiles && depth == 0 {
		candidates = appendUnseenRootFileCandidates(resolver, seen, candidates)
	}
	return candidates
}

func appendUnseenRootFileCandidates(resolver file.Resolver, seen map[file.Coordinates]int, candidates []archiveCandidate) []archiveCandidate {
	rootFiles, err := resolver.FilesByGlob("**/*")
	if err != nil {
		log.WithFields("error", err).Debug("unable to list root files that may carry an appended archive")
		return candidates
	}
	for _, loc := range rootFiles {
		// Enforce the root-level invariant without relying on "/*" globs (which fail in
		// ChrootContext.ToNativeGlob on Windows), so subdirectories are never probed even if a
		// caller passes WithIncludeRootFiles on a multi-directory resolver.
		if strings.Contains(strings.TrimPrefix(loc.RealPath, "/"), "/") {
			continue
		}
		if _, dup := seen[loc.Coordinates]; dup {
			continue
		}
		seen[loc.Coordinates] = len(candidates)
		candidates = append(candidates, archiveCandidate{location: loc})
	}
	return candidates
}

// mergeArchiveResults copies everything found in an archive into its parent's SBOM.
func mergeArchiveResults(found *sbom.SBOM, builder sbomsync.Builder) {
	if pkgs := found.Artifacts.Packages.Sorted(); len(pkgs) > 0 {
		builder.AddPackages(pkgs...)
	}
	if accessor, ok := builder.(sbomsync.Accessor); ok {
		accessor.WriteToSBOM(func(s *sbom.SBOM) {
			mergeFileArtifacts(&s.Artifacts, &found.Artifacts)
		})
	}
	if len(found.Relationships) > 0 {
		builder.AddRelationships(found.Relationships...)
	}
}

// NewArchiveContainsTask relates each archive to every file the SBOM describes directly within it. It must
// run after every other task, so the files within archives are those the scan root's configuration
// selects (file selection, unknowns, package evidence) and no others.
func NewArchiveContainsTask() Task {
	fn := func(_ context.Context, _ file.Resolver, builder sbomsync.Builder) error {
		var rels []artifact.Relationship
		builder.(sbomsync.Accessor).ReadFromSBOM(func(s *sbom.SBOM) {
			rels = archiveContains(s.AllCoordinates())
		})
		builder.AddRelationships(rels...)
		return nil
	}
	return NewTask("archive-contains", fn)
}

// archiveContains relates the archive holding each file within one to that file, and each such archive to
// the archive holding it, so an archive the SBOM does not otherwise describe still links what is within it.
func archiveContains(coordinates []file.Coordinates) []artifact.Relationship {
	related := file.NewCoordinateSet(coordinates...)
	var rels []artifact.Relationship
	for _, c := range coordinates {
		for {
			container, ok := archive.ContainingArchive(c)
			if !ok {
				break
			}
			rels = append(rels, artifact.Relationship{From: container, To: c, Type: artifact.ContainsRelationship})
			if related.Contains(container) {
				break
			}
			related.Add(container)
			c = container
		}
	}
	return rels
}

func mergeFileArtifacts(dst, src *sbom.Artifacts) {
	mergeInto(&dst.FileMetadata, src.FileMetadata)
	mergeInto(&dst.FileDigests, src.FileDigests)
	mergeInto(&dst.FileContents, src.FileContents)
	mergeInto(&dst.FileLicenses, src.FileLicenses)
	mergeInto(&dst.Executables, src.Executables)
	if len(src.Unknowns) > 0 && dst.Unknowns == nil {
		dst.Unknowns = map[file.Coordinates][]string{}
	}
	for coordinates, reasons := range src.Unknowns {
		dst.Unknowns[coordinates] = append(dst.Unknowns[coordinates], reasons...)
	}
}

func mergeInto[K comparable, V any](dst *map[K]V, src map[K]V) {
	if len(src) == 0 {
		return
	}
	if *dst == nil {
		*dst = make(map[K]V, len(src))
	}
	maps.Copy(*dst, src)
}
