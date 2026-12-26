package syft

import (
	"context"
	"fmt"
	"path"
	"runtime"
	"sort"
	"strings"

	"github.com/dustin/go-humanize"
	"github.com/scylladb/go-set/strset"

	"github.com/anchore/go-sync"
	"github.com/anchore/syft/internal"
	"github.com/anchore/syft/internal/archive"
	"github.com/anchore/syft/internal/bus"
	"github.com/anchore/syft/internal/licenses"
	"github.com/anchore/syft/internal/log"
	"github.com/anchore/syft/internal/sbomsync"
	"github.com/anchore/syft/internal/task"
	"github.com/anchore/syft/internal/tmpdir"
	"github.com/anchore/syft/syft/artifact"
	"github.com/anchore/syft/syft/cataloging"
	"github.com/anchore/syft/syft/event/monitor"
	"github.com/anchore/syft/syft/file"
	"github.com/anchore/syft/syft/internal/fileresolver"
	"github.com/anchore/syft/syft/pkg"
	"github.com/anchore/syft/syft/sbom"
	"github.com/anchore/syft/syft/source"
)

// CreateSBOM creates a software bill-of-materials from the given source. If the CreateSBOMConfig is nil, then
// default options will be used.
//
//nolint:funlen
func CreateSBOM(ctx context.Context, src source.Source, cfg *CreateSBOMConfig) (*sbom.SBOM, error) {
	cfg, err := checkedConfig(cfg)
	if err != nil {
		return nil, err
	}

	srcMetadata := src.Describe()

	// Select tasks before constructing the file resolver so invalid cataloger selections or
	// unsupported source metadata fail fast without walking directories on disk.
	pkgTasks, fileTasks, selectionEvidence, err := cfg.selectTasks(srcMetadata)
	if err != nil {
		return nil, err
	}

	resolver, err := src.FileResolver(cfg.Search.Scope)
	if err != nil {
		return nil, fmt.Errorf("unable to get file resolver: %w", err)
	}

	effectiveCfg, archiveOpts := resolveSingleFileArchiveConfig(ctx, cfg, src, resolver)

	taskGroups, audit := effectiveCfg.assembleTaskGroups(srcMetadata, sourceExclusions(src), pkgTasks, fileTasks, selectionEvidence, archiveOpts...)

	s := sbom.SBOM{
		Source: srcMetadata,
		Descriptor: sbom.Descriptor{
			Name:    effectiveCfg.ToolName,
			Version: effectiveCfg.ToolVersion,
			Configuration: configurationAuditTrail{
				Search:         effectiveCfg.Search,
				Relationships:  effectiveCfg.Relationships,
				DataGeneration: effectiveCfg.DataGeneration,
				Packages:       effectiveCfg.packagesWithArchiveSearch(),
				Files:          effectiveCfg.Files,
				Archive:        effectiveCfg.Archive,
				Licenses:       effectiveCfg.Licenses,
				Catalogers:     *audit,
				ExtraConfigs:   effectiveCfg.ToolConfiguration,
			},
		},
		Artifacts: sbom.Artifacts{
			Packages: pkg.NewCollection(),
		},
	}

	// check if the caller already provided a TempDir; if so, don't clean it up (the caller owns it)
	callerOwnsTempDir := tmpdir.FromContext(ctx) != nil

	// setup everything we need in context: license scanner, executors, temp storage, etc.
	ctx, err = setupContext(ctx, effectiveCfg)
	if err != nil {
		return nil, err
	}

	if !callerOwnsTempDir {
		if td := tmpdir.FromContext(ctx); td != nil {
			defer func() {
				if err := td.Cleanup(); err != nil {
					log.Warnf("failed to clean up temp dir: %v", err)
				}
			}()
		}
	}

	catalogingProgress := monitorCatalogingTask(ctx, src.ID(), taskGroups)
	packageCatalogingProgress := monitorPackageCatalogingTask(ctx)

	builder := sbomsync.NewBuilder(&s, monitorPackageCount(packageCatalogingProgress))
	for i := range taskGroups {
		err = sync.Collect(&ctx, cataloging.ExecutorFile, sync.ToSeq(taskGroups[i]), func(t task.Task) (any, error) {
			return nil, task.RunTask(ctx, t, resolver, builder, catalogingProgress)
		}, nil)
		if err != nil {
			// TODO: tie this to the open progress monitors...
			return nil, fmt.Errorf("failed to run tasks: %w", err)
		}
	}

	packageCatalogingProgress.SetCompleted()
	catalogingProgress.SetCompleted()

	return &s, nil
}

func setupContext(ctx context.Context, cfg *CreateSBOMConfig) (context.Context, error) {
	// configure parallel executors
	ctx = setContextExecutors(ctx, cfg)

	// one progress row per cataloger for the whole scan, however many archives it is run against
	ctx = bus.WithCatalogerTaskRegistry(ctx)

	// the archive cataloger task recurses into jars too, so the java cataloger must not unarchive them itself
	if cfg.Archive.MaxDepth != 0 {
		ctx = archive.WithNestedCataloging(ctx)
	}

	// configure temp dir factory for catalogers (if not already set)
	if tmpdir.FromContext(ctx) == nil {
		ctx, _ = tmpdir.Root(ctx, "syft-cataloger")
	}

	// configure license scanner
	// skip injecting a license scanner if one already set on context
	if licenses.IsContextLicenseScannerSet(ctx) {
		return ctx, nil
	}

	return SetContextLicenseScanner(ctx, cfg.Licenses)
}

// SetContextLicenseScanner creates and sets a license scanner
// on the provided context using the provided license config.
func SetContextLicenseScanner(ctx context.Context, cfg cataloging.LicenseConfig) (context.Context, error) {
	// inject a single license scanner and content config for all package cataloging tasks into context
	licenseScanner, err := licenses.NewDefaultScanner(
		licenses.WithCoverage(cfg.Coverage),
	)
	if err != nil {
		return nil, fmt.Errorf("could not build licenseScanner for cataloging: %w", err)
	}
	ctx = licenses.SetContextLicenseScanner(ctx, licenseScanner)
	return ctx, nil
}

func setContextExecutors(ctx context.Context, cfg *CreateSBOMConfig) context.Context {
	parallelism := 0
	if cfg != nil {
		parallelism = cfg.Parallelism
	}
	// executor parallelism is: 0 == serial, no goroutines, 1 == max 1 goroutine
	// so if they set 1, we just run in serial to avoid overhead, and treat 0 as default, reasonable max for the system
	// negative is unbounded, so no need for any other special handling
	switch parallelism {
	case 0:
		parallelism = runtime.NumCPU() * 4
	case 1:
		parallelism = 0 // run in serial, don't spawn goroutines
	case -99:
		parallelism = 1 // special case to catch incorrect executor usage during testing
	}
	// set up executors for each dimension we want to coordinate bounds for
	if !sync.HasContextExecutor(ctx, cataloging.ExecutorCPU) {
		ctx = sync.SetContextExecutor(ctx, cataloging.ExecutorCPU, sync.NewExecutor(parallelism))
	}
	if !sync.HasContextExecutor(ctx, cataloging.ExecutorFile) {
		ctx = sync.SetContextExecutor(ctx, cataloging.ExecutorFile, sync.NewExecutor(parallelism))
	}
	return ctx
}

func monitorPackageCount(prog *monitor.TaskProgress) func(s *sbom.SBOM) {
	return func(s *sbom.SBOM) {
		count := humanize.Comma(int64(s.Artifacts.Packages.PackageCount()))
		prog.AtomicStage.Set(fmt.Sprintf("%s packages", count))
	}
}

func monitorPackageCatalogingTask(ctx context.Context) *monitor.TaskProgress {
	info := monitor.GenericTask{
		Title: monitor.Title{
			Default: "Packages",
		},
		ID:            monitor.PackageCatalogingTaskID,
		HideOnSuccess: false,
		ParentID:      monitor.TopLevelCatalogingTaskID,
	}

	return bus.StartCatalogerTask(ctx, info, -1, "")
}

func monitorCatalogingTask(ctx context.Context, srcID artifact.ID, tasks [][]task.Task) *monitor.TaskProgress {
	info := monitor.GenericTask{
		Title: monitor.Title{
			Default:      "Catalog contents",
			WhileRunning: "Cataloging contents",
			OnSuccess:    "Cataloged contents",
		},
		ID:            monitor.TopLevelCatalogingTaskID,
		Context:       string(srcID),
		HideOnSuccess: false,
	}

	var length int64
	for _, tg := range tasks {
		length += int64(len(tg))
	}

	return bus.StartCatalogerTask(ctx, info, length, "")
}

func formatTaskNames(tasks []task.Task) []string {
	set := strset.New()
	for _, td := range tasks {
		if td == nil {
			continue
		}
		set.Add(td.Name())
	}
	list := set.List()
	sort.Strings(list)
	return list
}

// sourceExclusions returns the exclusion patterns the source was configured with, so the same
// exclusions apply inside the archives found in it.
func sourceExclusions(src source.Source) []string {
	if excluder, ok := src.(source.PathExcluder); ok {
		return excluder.ExcludedPaths()
	}
	return nil
}

// singleFileArchiveDefaultMaxDepth is the depth used when a single-file source carries an
// extensionless or appended zip payload (such as a self-extracting binary) and nested archive
// cataloging was not otherwise configured. Depth 2 extracts the outer file's zip payload (depth 1)
// and any direct Java archives inside it (depth 2, e.g. JARs inside a Bazel release binary), while
// restricting depth > 0 to javaArchiveExtensions so unindexed archives like .tar.gz are not
// unexpectedly expanded when MaxDepth == 0.
const singleFileArchiveDefaultMaxDepth = 2

type archiveExtractionSkipper interface {
	SkipExtractArchive() bool
}

// javaArchiveExtensions mirrors the archive extensions handled directly by java-archive-cataloger
// (see syft/pkg/cataloger/java/archive_parser.go). Leaving these to the java cataloger preserves
// existing behavior when nested archive cataloging is disabled.
var javaArchiveExtensions = map[string]struct{}{
	".jar":  {},
	".war":  {},
	".ear":  {},
	".par":  {},
	".sar":  {},
	".nar":  {},
	".jpi":  {},
	".hpi":  {},
	".kar":  {},
	".far":  {},
	".lpkg": {},
	".rar":  {},
	".zap":  {},
}

// resolveSingleFileArchiveConfig wires root-file archive probing for single-file sources
// (*fileresolver.File). When nested archive cataloging is already enabled, the root file is added as
// a candidate so extensionless self-extracting binaries are discovered. When nested archive
// cataloging is off, a non-Java single file carrying a valid zip payload enables the archive
// cataloger on a cloned config so both the original file (for binary catalogers) and its embedded
// zip contents are cataloged without mutating the caller's config.
func resolveSingleFileArchiveConfig(ctx context.Context, cfg *CreateSBOMConfig, src source.Source, resolver file.Resolver) (*CreateSBOMConfig, []task.ArchiveCatalogerOption) {
	if _, ok := resolver.(*fileresolver.File); !ok {
		return cfg, nil
	}

	opts := []task.ArchiveCatalogerOption{task.WithIncludeRootFiles()}
	if cfg.Archive.MaxDepth != 0 {
		return cfg, opts
	}

	if skipper, ok := src.(archiveExtractionSkipper); ok && skipper.SkipExtractArchive() {
		return cfg, nil
	}

	if cfg.Archive.MaxMemoryBytes == 0 && cfg.Archive.MaxDiskBytes == 0 {
		return cfg, nil
	}

	if !hasUnextractedZipPayload(ctx, resolver) {
		return cfg, nil
	}

	effective := *cfg
	effective.Archive = effective.Archive.WithMaxDepth(singleFileArchiveDefaultMaxDepth)
	return &effective, append(opts, task.WithNestedZipExtensions(javaArchiveExtensions))
}

func hasUnextractedZipPayload(ctx context.Context, resolver file.Resolver) bool {
	locs, err := resolver.FilesByGlob("**/*")
	if err != nil || len(locs) != 1 {
		return false
	}
	loc := locs[0]
	if _, isJavaArchive := javaArchiveExtensions[strings.ToLower(path.Ext(loc.RealPath))]; isJavaArchive {
		return false
	}

	rc, err := resolver.FileContentsByLocation(loc)
	if err != nil {
		return false
	}
	defer internal.CloseAndLogError(rc, loc.FullNestedPath())

	ras, ok := rc.(archive.ReaderAtSeeker)
	if !ok {
		return false
	}
	return archive.IsZipArchive(ctx, path.Base(loc.RealPath), ras)
}
