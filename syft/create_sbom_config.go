package syft

import (
	"context"
	"errors"
	"fmt"
	"runtime/debug"
	"slices"
	"strings"

	"github.com/anchore/syft/internal/log"
	"github.com/anchore/syft/internal/task"
	"github.com/anchore/syft/syft/cataloging"
	"github.com/anchore/syft/syft/cataloging/filecataloging"
	"github.com/anchore/syft/syft/cataloging/pkgcataloging"
	"github.com/anchore/syft/syft/file"
	"github.com/anchore/syft/syft/pkg"
	"github.com/anchore/syft/syft/sbom"
	"github.com/anchore/syft/syft/source"
)

// CreateSBOMConfig specifies all parameters needed for creating an SBOM.
type CreateSBOMConfig struct {
	// required configuration input to specify how cataloging should be performed
	Compliance         cataloging.ComplianceConfig
	Search             cataloging.SearchConfig
	Relationships      cataloging.RelationshipsConfig
	Unknowns           cataloging.UnknownsConfig
	DataGeneration     cataloging.DataGenerationConfig
	Packages           pkgcataloging.Config
	Licenses           cataloging.LicenseConfig
	Files              filecataloging.Config
	Archive            cataloging.ArchiveSearchConfig
	Parallelism        int
	CatalogerSelection cataloging.SelectionRequest
	SBOMit             cataloging.SBOMitConfig

	// audit what tool is being used to generate the SBOM
	ToolName          string
	ToolVersion       string
	ToolConfiguration any

	packageTaskFactories       task.Factories
	packageCatalogerReferences []pkgcataloging.CatalogerReference
}

func DefaultCreateSBOMConfig() *CreateSBOMConfig {
	return &CreateSBOMConfig{
		Compliance:           cataloging.DefaultComplianceConfig(),
		Search:               cataloging.DefaultSearchConfig(),
		Relationships:        cataloging.DefaultRelationshipsConfig(),
		DataGeneration:       cataloging.DefaultDataGenerationConfig(),
		Packages:             pkgcataloging.DefaultConfig(),
		Licenses:             cataloging.DefaultLicenseConfig(),
		Files:                filecataloging.DefaultConfig(),
		Archive:              cataloging.DefaultArchiveSearchConfig(),
		SBOMit:               cataloging.DefaultSBOMitConfig(),
		Parallelism:          0, // use default: run in parallel based on number of CPUs
		packageTaskFactories: task.DefaultPackageTaskFactories(),

		// library consumers are free to override the tool values to fit their needs, however, we have some sane defaults
		// to ensure that SBOMs generated don't have missing tool metadata.
		ToolName:    "syft",
		ToolVersion: syftVersion(),
	}
}

func syftVersion() string {
	// extract the syft version from the go module info from the current binary that is running. This is useful for
	// library consumers to at least encode the version of syft that was used to generate the SBOM. Note: we don't
	// use the version info from main because it's baked in with ldflags, which we don't control for library consumers.
	// This approach won't work in all cases though, such as when the binary is stripped of the buildinfo section.

	buildInfo, ok := debug.ReadBuildInfo()
	if !ok {
		return ""
	}

	for _, d := range buildInfo.Deps {
		if d.Path == "github.com/anchore/syft" && d.Version != "(devel)" {
			return d.Version
		}
	}

	return ""
}

// WithTool allows for setting the specific name, version, and any additional configuration that is not captured
// in the syft default API configuration. This could cover inputs for catalogers that were user-provided, thus,
// is not visible to the syft API, but would be useful to see in the SBOM output.
func (c *CreateSBOMConfig) WithTool(name, version string, cfg ...any) *CreateSBOMConfig {
	c.ToolName = name
	c.ToolVersion = version
	c.ToolConfiguration = cfg
	return c
}

// WithParallelism allows for setting the number of concurrent cataloging tasks that can be performed at once
func (c *CreateSBOMConfig) WithParallelism(p int) *CreateSBOMConfig {
	c.Parallelism = p
	return c
}

// WithComplianceConfig allows for setting the specific compliance configuration for cataloging.
func (c *CreateSBOMConfig) WithComplianceConfig(cfg cataloging.ComplianceConfig) *CreateSBOMConfig {
	c.Compliance = cfg
	return c
}

// WithSearchConfig allows for setting the specific search configuration for cataloging.
func (c *CreateSBOMConfig) WithSearchConfig(cfg cataloging.SearchConfig) *CreateSBOMConfig {
	c.Search = cfg
	return c
}

// WithRelationshipsConfig allows for defining the specific relationships that should be captured during cataloging.
func (c *CreateSBOMConfig) WithRelationshipsConfig(cfg cataloging.RelationshipsConfig) *CreateSBOMConfig {
	c.Relationships = cfg
	return c
}

// WithUnknownsConfig allows for defining the specific behavior dealing with unknowns
func (c *CreateSBOMConfig) WithUnknownsConfig(cfg cataloging.UnknownsConfig) *CreateSBOMConfig {
	c.Unknowns = cfg
	return c
}

// WithDataGenerationConfig allows for defining what data elements that cannot be discovered from the underlying
// target being scanned that should be generated after package creation.
func (c *CreateSBOMConfig) WithDataGenerationConfig(cfg cataloging.DataGenerationConfig) *CreateSBOMConfig {
	c.DataGeneration = cfg
	return c
}

// WithPackagesConfig allows for defining any specific package cataloging behavior for syft-implemented catalogers.
func (c *CreateSBOMConfig) WithPackagesConfig(cfg pkgcataloging.Config) *CreateSBOMConfig {
	c.Packages = cfg
	return c
}

// WithLicenseConfig allows for defining any specific license cataloging behavior for syft-implemented catalogers.
func (c *CreateSBOMConfig) WithLicenseConfig(cfg cataloging.LicenseConfig) *CreateSBOMConfig {
	c.Licenses = cfg
	return c
}

// WithFilesConfig allows for defining file-based cataloging parameters.
func (c *CreateSBOMConfig) WithFilesConfig(cfg filecataloging.Config) *CreateSBOMConfig {
	c.Files = cfg
	return c
}

// WithSBOMitConfig configures enrichment of the SBOM from in-toto/witness attestations.
func (c *CreateSBOMConfig) WithSBOMitConfig(cfg cataloging.SBOMitConfig) *CreateSBOMConfig {
	c.SBOMit = cfg
	return c
}

// WithArchiveConfig sets how archives are cataloged: how deep to recurse into nested archives (MaxDepth
// 0, the default, does not recurse) and how much extracted content the scan may hold at once.
func (c *CreateSBOMConfig) WithArchiveConfig(cfg cataloging.ArchiveSearchConfig) *CreateSBOMConfig {
	c.Archive = cfg
	return c
}

// WithoutFiles allows for disabling file cataloging altogether.
func (c *CreateSBOMConfig) WithoutFiles() *CreateSBOMConfig {
	c.Files = filecataloging.Config{
		Selection: file.NoFilesSelection,
		Hashers:   nil,
	}
	return c
}

// WithCatalogerSelection allows for adding to, removing from, or sub-selecting the final set of catalogers by name or tag.
func (c *CreateSBOMConfig) WithCatalogerSelection(selection cataloging.SelectionRequest) *CreateSBOMConfig {
	c.CatalogerSelection = selection
	return c
}

// WithoutCatalogers removes all catalogers from the final set of catalogers. This is useful if you want to only use
// user-provided catalogers (without the default syft-provided catalogers).
func (c *CreateSBOMConfig) WithoutCatalogers() *CreateSBOMConfig {
	c.packageTaskFactories = nil
	c.packageCatalogerReferences = nil
	return c
}

// WithCatalogers allows for adding user-provided catalogers to the final set of catalogers that will always be run
// regardless of the source type or any cataloger selections provided.
func (c *CreateSBOMConfig) WithCatalogers(catalogerRefs ...pkgcataloging.CatalogerReference) *CreateSBOMConfig {
	for i := range catalogerRefs {
		// ensure that all package catalogers have the package tag
		catalogerRefs[i].Tags = append(catalogerRefs[i].Tags, pkgcataloging.PackageTag)
	}
	c.packageCatalogerReferences = append(c.packageCatalogerReferences, catalogerRefs...)

	return c
}

// makeTaskGroups considers the entire configuration and finalizes the set of tasks to be run. Tasks are run in
// groups, where each task in a group can be run concurrently, while tasks in different groups must be run serially.
// The final set of task groups is returned along with a cataloger manifest that describes the catalogers that were
// selected and the tokens that were sensitive to this selection (both for adding and removing from the final set).
//
// exclusions are the source's exclusion patterns, which the archive cataloger applies inside each archive.
func (c *CreateSBOMConfig) makeTaskGroups(src source.Description, exclusions []string) ([][]task.Task, *catalogerManifest, error) {
	var taskGroups [][]task.Task

	// generate package and file tasks based on the configuration
	environmentTasks := c.environmentTasks()
	scopeTasks := c.scopeTasks()
	relationshipsTasks := c.relationshipTasks(src)
	osFeatureDetectionTasks := c.osFeatureDetectionTasks()

	pkgTasks, fileTasks, selectionEvidence, err := c.selectTasks(src)
	if err != nil {
		return nil, nil, err
	}

	// the same package and file catalogers run against the contents of every archive, after the scan
	// root and before relationship and unknowns post-processing
	archiveTask := task.NewArchiveCatalogerTask(c.Archive, c.Unknowns, pkgTasks, fileTasks, exclusions)

	// the archive cataloger reports the archives it does not expand, which the labeler can only guess at
	unknowns := c.Unknowns
	if archiveTask != nil {
		unknowns.IncludeUnexpandedArchives = false
	}
	unknownTasks := unknownsTasks(unknowns)

	// combine the user-provided and configured tasks
	taskGroups = append(taskGroups, c.catalogingTaskGroups(pkgTasks, fileTasks, archiveTask)...)

	// all scope work must be done after all nodes (files and packages) have been cataloged and before the relationship
	if len(scopeTasks) > 0 {
		taskGroups = append(taskGroups, scopeTasks)
	}

	// all relationship work must be done after all nodes (files and packages) have been cataloged
	if len(relationshipsTasks) > 0 {
		taskGroups = append(taskGroups, relationshipsTasks)
	}

	// all unknowns tasks should happen after all scanning is complete
	if len(unknownTasks) > 0 {
		taskGroups = append(taskGroups, unknownTasks)
	}

	// osFeatureDetectionTasks should happen after package scanning is complete
	if len(osFeatureDetectionTasks) > 0 {
		taskGroups = append(taskGroups, osFeatureDetectionTasks)
	}

	// archives are related to the files within them only once every task has decided which files are described
	if archiveTask != nil {
		taskGroups = append(taskGroups, []task.Task{task.NewArchiveContainsTask()})
	}

	// identifying the environment (i.e. the linux release) must be done first as this is required for package cataloging
	taskGroups = append(
		[][]task.Task{
			environmentTasks,
		},
		taskGroups...,
	)

	var allTasks []task.Task
	allTasks = append(allTasks, pkgTasks...)
	allTasks = append(allTasks, fileTasks...)
	if archiveTask != nil {
		allTasks = append(allTasks, archiveTask)
	}

	return taskGroups, &catalogerManifest{
		Requested: selectionEvidence.Request,
		Used:      formatTaskNames(allTasks),
	}, nil
}

// catalogingTaskGroups orders the tasks that catalog nodes (packages and files): packages first, then the archive
// task and the sbomit task when enabled, with file tasks placed after them.
func (c *CreateSBOMConfig) catalogingTaskGroups(pkgTasks, fileTasks []task.Task, archiveTask task.Task) [][]task.Task {
	var taskGroups [][]task.Task
	switch {
	case c.Files.Selection == file.FilesOwnedByPackageSelection && archiveTask != nil:
		// the archive task describes archives at the root too (java leaves them to it), so the root file
		// catalogers must run after it to see those packages
		taskGroups = append(taskGroups, pkgTasks, []task.Task{archiveTask})
	case c.Files.Selection == file.FilesOwnedByPackageSelection:
		// special case: we need the package info when we are cataloging files owned by packages
		taskGroups = append(taskGroups, pkgTasks)
	case archiveTask != nil:
		taskGroups = append(taskGroups, append(pkgTasks, fileTasks...), []task.Task{archiveTask})
	default:
		taskGroups = append(taskGroups, append(pkgTasks, fileTasks...))
	}

	// SBOMit Task should run after all packages have been cataloged, and before file tasks and relationship tasks.
	// This ensures that any files or packages added by the SBOMit task get proper package metadata and hashes.
	if c.SBOMit.Enabled {
		taskGroups = append(taskGroups, []task.Task{task.NewSBOMitTask(task.CatalogingFactoryConfig{
			RelationshipsConfig:  c.Relationships,
			DataGenerationConfig: c.DataGeneration,
			LicenseConfig:        c.Licenses,
			FilesConfig:          c.Files,
		}, c.SBOMit)})
	}

	if c.Files.Selection == file.FilesOwnedByPackageSelection {
		taskGroups = append(taskGroups, fileTasks)
	}
	return taskGroups
}

// fileTasks returns the set of tasks that should be run to catalog files.
func (c *CreateSBOMConfig) fileTasks(cfg task.CatalogingFactoryConfig) ([]task.Task, error) {
	tsks, err := task.DefaultFileTaskFactories().Tasks(cfg)
	if err != nil {
		return nil, fmt.Errorf("unable to create file cataloger tasks: %w", err)
	}

	return tsks, nil
}

// selectTasks returns the set of tasks that should be run to catalog packages and files.
func (c *CreateSBOMConfig) selectTasks(src source.Description) ([]task.Task, []task.Task, *task.Selection, error) {
	cfg := c.catalogingFactoryConfig()

	pkgCatalogers, finalFileTasks, selection, err := c.selectCatalogers(cfg, src)
	if err != nil {
		return nil, nil, nil, err
	}

	finalPkgTasks := make([]task.Task, 0, len(pkgCatalogers))
	for _, cataloger := range pkgCatalogers {
		finalPkgTasks = append(finalPkgTasks, task.NewPackageTask(cfg, cataloger))
	}

	if deprecatedNames := deprecatedTasks([][]task.Task{finalPkgTasks, finalFileTasks}); len(deprecatedNames) > 0 {
		log.WithFields("catalogers", strings.Join(deprecatedNames, ", ")).Warn("deprecated catalogers are being used (please remove them from your configuration)")
	}

	logTaskNames(finalPkgTasks, "package cataloger")
	logTaskNames(finalFileTasks, "file cataloger")

	if len(finalPkgTasks) == 0 {
		log.Debug("no package catalogers selected")
	}

	if len(finalFileTasks) == 0 {
		if c.Files.Selection != file.NoFilesSelection {
			log.Warnf("no file catalogers selected but file selection is configured as %q (this may be unintentional)", c.Files.Selection)
		} else {
			log.Debug("no file catalogers selected")
		}
	}

	return finalPkgTasks, finalFileTasks, selection, nil
}

func deprecatedTasks(taskGroups [][]task.Task) []string {
	// we want to identify any deprecated catalogers that are being used but default selections will always additionally select `file`
	// catalogers. For this reason, we must explicitly remove `file` catalogers in the selection request. This means if we
	// deprecate a file cataloger we will need special processing.
	_, selection, err := task.SelectInGroups(taskGroups, cataloging.SelectionRequest{DefaultNamesOrTags: []string{pkgcataloging.DeprecatedTag}, RemoveNamesOrTags: []string{filecataloging.FileTag}})
	if err != nil {
		// ignore the error, as it is not critical
		return nil
	}
	return selection.Result.List()
}

func logTaskNames(tasks []task.Task, kind string) {
	// log as tree output (like tree command)
	log.Debugf("selected %d %s tasks", len(tasks), kind)
	names := formatTaskNames(tasks)
	for idx, t := range names {
		if idx == len(tasks)-1 {
			log.Tracef("└── %s", t)
		} else {
			log.Tracef("├── %s", t)
		}
	}
}

func finalTaskSelectionRequest(req cataloging.SelectionRequest, src source.Description) (*cataloging.SelectionRequest, error) {
	// req is a copy, but its slices still share the caller's backing arrays (the config's CatalogerSelection), and
	// selection runs more than once per config (listing via syft/exp, then the scan), so never write through them
	req.DefaultNamesOrTags = slices.Clone(req.DefaultNamesOrTags)
	req.SubSelectTags = slices.Clone(req.SubSelectTags)
	req.RemoveNamesOrTags = slices.Clone(req.RemoveNamesOrTags)

	if len(req.DefaultNamesOrTags) == 0 {
		defaultTags, err := findDefaultTags(src)
		if err != nil {
			return nil, fmt.Errorf("unable to determine default cataloger tag: %w", err)
		}

		req.DefaultNamesOrTags = append(req.DefaultNamesOrTags, defaultTags...)

		req.RemoveNamesOrTags = replaceDefaultTagReferences(defaultTags, req.RemoveNamesOrTags)
		req.SubSelectTags = replaceDefaultTagReferences(defaultTags, req.SubSelectTags)
	}

	return &req, nil
}

func init() {
	// let syft/exp share the selection path used by CreateSBOM without exporting more of CreateSBOMConfig
	task.SelectConfigPackageCatalogers = func(config any, src source.Description) ([]pkg.Cataloger, error) {
		c, ok := config.(*CreateSBOMConfig)
		if !ok {
			return nil, fmt.Errorf("expected a *syft.CreateSBOMConfig, got %T", config)
		}
		c, err := checkedConfig(c)
		if err != nil {
			return nil, err
		}
		catalogers, _, _, err := c.selectCatalogers(c.catalogingFactoryConfig(), src)
		return catalogers, err
	}
}

// checkedConfig returns the config a scan runs with: the defaults for a nil config, or an error for one a scan rejects.
// CreateSBOM and syft/exp both start here.
func checkedConfig(cfg *CreateSBOMConfig) (*CreateSBOMConfig, error) {
	if cfg == nil {
		cfg = DefaultCreateSBOMConfig()
	}
	if err := cfg.validate(); err != nil {
		return nil, fmt.Errorf("invalid configuration: %w", err)
	}
	return cfg, nil
}

// selectCatalogers returns the package catalogers (not yet constructed) and file tasks a scan of the given source
// would run, or an error when that is nothing. CreateSBOM and syft/exp both go through it (after checkedConfig), so
// listing catalogers for a config and source always agrees with what a scan would run.
func (c *CreateSBOMConfig) selectCatalogers(cfg task.CatalogingFactoryConfig, src source.Description) ([]pkg.Cataloger, []task.Task, *task.Selection, error) {
	catalogers, err := c.packageCatalogers(cfg)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("unable to create package catalogers: %w", err)
	}

	req, err := finalTaskSelectionRequest(c.CatalogerSelection, src)
	if err != nil {
		return nil, nil, nil, err
	}

	fileTasks, err := c.fileTasks(cfg)
	if err != nil {
		return nil, nil, nil, err
	}

	selected, selectedFileTasks, selection, err := task.SelectPackageCatalogers(catalogers, fileTasks, *req)
	if err != nil {
		return nil, nil, nil, err
	}
	if len(selected) == 0 && len(selectedFileTasks) == 0 {
		return nil, nil, nil, errors.New("no catalogers selected")
	}
	return selected, selectedFileTasks, selection, nil
}

func (c *CreateSBOMConfig) catalogingFactoryConfig() task.CatalogingFactoryConfig {
	return task.CatalogingFactoryConfig{
		SearchConfig:         c.Search,
		RelationshipsConfig:  c.Relationships,
		DataGenerationConfig: c.DataGeneration,
		PackagesConfig:       c.packagesWithArchiveSearch(),
		LicenseConfig:        c.Licenses,
		ComplianceConfig:     c.Compliance,
		FilesConfig:          c.Files,
	}
}

func (c *CreateSBOMConfig) packageCatalogers(cfg task.CatalogingFactoryConfig) ([]pkg.Cataloger, error) {
	var catalogers []pkg.Cataloger
	for _, factory := range c.packageTaskFactories {
		packageFactory, ok := factory.(task.PackageFactory)
		if !ok {
			continue
		}

		catalogers = append(catalogers, packageFactory.PackageCataloger(cfg))
	}

	for _, catalogerRef := range c.packageCatalogerReferences {
		if catalogerRef.Cataloger == nil {
			return nil, fmt.Errorf("provided cataloger reference without a cataloger")
		}
		if !catalogerRef.AlwaysEnabled && len(catalogerRef.Tags) == 0 {
			return nil, fmt.Errorf("provided cataloger reference without tags")
		}

		// the reference decides always-enabled, even for a cataloger that was already marked
		cataloger := task.SelectablePackageCataloger(catalogerRef.Cataloger, catalogerRef.Tags...)
		catalogers = append(catalogers, task.AlwaysEnabled(cataloger, catalogerRef.AlwaysEnabled))
	}

	return catalogers, nil
}

// scopeTasks returns the set of tasks that should be run to generate additional scope information
func (c *CreateSBOMConfig) scopeTasks() []task.Task {
	var tsks []task.Task
	if c.Search.Scope == source.DeepSquashedScope {
		if t := task.NewDeepSquashedScopeCleanupTask(); t != nil {
			tsks = append(tsks, t)
		}
	}
	return tsks
}

// relationshipTasks returns the set of tasks that should be run to generate additional relationships as well as
// prune existing relationships.
func (c *CreateSBOMConfig) relationshipTasks(src source.Description) []task.Task {
	var tsks []task.Task

	if t := task.NewRelationshipsTask(c.Relationships, src); t != nil {
		tsks = append(tsks, t)
	}
	return tsks
}

// environmentTasks returns the set of tasks that should be run to identify what is being scanned or the context
// of where it is being scanned. Today this is used to identify the linux distribution release for container images
// being scanned.
func (c *CreateSBOMConfig) environmentTasks() []task.Task {
	var tsks []task.Task

	if t := task.NewEnvironmentTask(); t != nil {
		tsks = append(tsks, t)
	}
	return tsks
}

// unknownsTasks returns a set of tasks that perform any necessary post-processing
// to identify SBOM elements as unknowns
func unknownsTasks(cfg cataloging.UnknownsConfig) []task.Task {
	var tasks []task.Task

	if t := task.NewUnknownsLabelerTask(cfg); t != nil {
		tasks = append(tasks, t)
	}

	return tasks
}

// osFeatureDetectionTasks returns a set of tasks that perform post-processing feature detection and update the SBOM accordingly
func (c *CreateSBOMConfig) osFeatureDetectionTasks() []task.Task {
	var tasks []task.Task

	if t := task.NewOSFeatureDetectionTask(); t != nil {
		tasks = append(tasks, t)
	}

	return tasks
}

// packagesWithArchiveSearch returns a copy of the packages config with the top-level archive search
// booleans applied to java, which is still the only cataloger that reads them.
//
// ponytail: a top-level boolean wins only when it differs from the default, so callers who set just
// java's deprecated copy see no change. Delete this along with that field.
func (c *CreateSBOMConfig) packagesWithArchiveSearch() pkgcataloging.Config {
	pkgs := c.Packages
	def := cataloging.DefaultArchiveSearchConfig()
	java := &pkgs.JavaArchive.ArchiveSearchConfig
	if c.Archive.IncludeIndexedArchives != def.IncludeIndexedArchives {
		java.IncludeIndexedArchives = c.Archive.IncludeIndexedArchives
	}
	if c.Archive.IncludeUnindexedArchives != def.IncludeUnindexedArchives {
		java.IncludeUnindexedArchives = c.Archive.IncludeUnindexedArchives
	}
	return pkgs
}

func (c *CreateSBOMConfig) validate() error {
	if c.Relationships.ExcludeBinaryPackagesWithFileOwnershipOverlap {
		if !c.Relationships.PackageFileOwnershipOverlap {
			return fmt.Errorf("invalid configuration: to exclude binary packages based on file ownership overlap relationships, cataloging file ownership overlap relationships must be enabled")
		}
	}
	if j := c.Packages.JavaArchive.ArchiveSearchConfig; j.MaxDepth != 0 || j.MaxMemoryBytes != 0 || j.MaxDiskBytes != 0 {
		return fmt.Errorf("invalid configuration: nested archive depth and limits are not java cataloger settings, set them with CreateSBOMConfig.Archive")
	}
	if a := c.Archive; a.MaxDepth != 0 && a.MaxMemoryBytes == 0 && a.MaxDiskBytes == 0 {
		return fmt.Errorf("invalid configuration: nested archive cataloging is enabled but its memory and disk limits are both 0, leaving nowhere to extract archives")
	}
	if c.SBOMit.Enabled {
		for pkgMgr, kinds := range c.SBOMit.Accept {
			for _, k := range kinds {
				if k != cataloging.SBOMitPathEvidence && k != cataloging.SBOMitDownloadEvidence {
					return fmt.Errorf("invalid configuration: sbomit accept[%q]: unknown evidence kind %q (want %q or %q)", pkgMgr, k, cataloging.SBOMitPathEvidence, cataloging.SBOMitDownloadEvidence)
				}
			}
		}
	}
	return nil
}

// Create creates an SBOM from the given source with the current SBOM configuration.
func (c *CreateSBOMConfig) Create(ctx context.Context, src source.Source) (*sbom.SBOM, error) {
	return CreateSBOM(ctx, src, c)
}

func findDefaultTags(src source.Description) ([]string, error) {
	switch m := src.Metadata.(type) {
	case source.ImageMetadata, source.OCIModelMetadata:
		return []string{pkgcataloging.ImageTag, filecataloging.FileTag}, nil
	case source.FileMetadata, source.DirectoryMetadata:
		return []string{pkgcataloging.DirectoryTag, filecataloging.FileTag}, nil
	case source.SnapMetadata:
		return []string{pkgcataloging.InstalledTag, filecataloging.FileTag}, nil
	default:
		return nil, fmt.Errorf("unable to determine default cataloger tag for source type=%T", m)
	}
}

func replaceDefaultTagReferences(defaultTags []string, lst []string) []string {
	for i, tag := range lst {
		if strings.ToLower(tag) == "default" {
			switch len(defaultTags) {
			case 0:
				lst[i] = ""
			case 1:
				lst[i] = defaultTags[0]
			default:
				// remove the default tag and add the individual tags
				lst = append(lst[:i], append(defaultTags, lst[i+1:]...)...)
			}
		}
	}
	return lst
}
