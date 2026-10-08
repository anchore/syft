package exp

import (
	"context"
	"fmt"
	"sort"

	"github.com/scylladb/go-set/strset"

	"github.com/anchore/syft/internal/task"
	"github.com/anchore/syft/syft"
	"github.com/anchore/syft/syft/artifact"
	"github.com/anchore/syft/syft/cataloging"
	"github.com/anchore/syft/syft/exp/capabilities"
	"github.com/anchore/syft/syft/file"
	"github.com/anchore/syft/syft/pkg"
	"github.com/anchore/syft/syft/source"
)

// Task describes a package cataloger before Syft constructs it.
type Task struct {
	cataloger pkg.Cataloger
}

// TaskOption configures a Task.
type TaskOption func(*Task)

// NewCatalogerTask creates a task for an existing package cataloger.
func NewCatalogerTask(cataloger pkg.Cataloger, options ...TaskOption) Task {
	result := Task{cataloger: task.SelectablePackageCataloger(cataloger)}
	for _, option := range options {
		option(&result)
	}
	return result
}

// NewCatalogerTaskFactory creates a task that constructs its cataloger when it runs.
func NewCatalogerTaskFactory(name string, catalogerFactory func() pkg.Cataloger, options ...TaskOption) Task {
	result := Task{cataloger: task.SelectablePackageCataloger(task.LazyPackageCataloger(name, catalogerFactory))}
	for _, option := range options {
		option(&result)
	}
	return result
}

// WithTags adds cataloger selection tags to a task.
func WithTags(tags ...string) TaskOption {
	return func(result *Task) {
		result.cataloger = task.SelectablePackageCataloger(result.cataloger, tags...)
	}
}

// AlwaysEnabled configures a task to ignore cataloger selection.
func AlwaysEnabled() TaskOption {
	return func(result *Task) {
		result.cataloger = task.AlwaysEnabled(result.cataloger)
	}
}

// Name returns the package cataloger name.
func (t Task) Name() string {
	return t.cataloger.Name()
}

// Tags returns the cataloger selection tags.
func (t Task) Tags() []string {
	return task.PackageCatalogerTags(t.cataloger)
}

// Capabilities returns the capabilities.yaml entry for the cataloger, as written in the file (runtime selection tags
// are available from Tags). Catalogers without an entry, e.g. custom catalogers, return false.
func (t Task) Capabilities() (capabilities.CatalogerEntry, bool) {
	entries, err := PackageCatalogerCapabilities()
	if err != nil {
		return capabilities.CatalogerEntry{}, false
	}
	for _, entry := range entries {
		if entry.Name == t.Name() {
			return entry, true
		}
	}
	return capabilities.CatalogerEntry{}, false
}

// AlwaysEnabled reports whether selection requests can remove the task.
func (t Task) AlwaysEnabled() bool {
	return task.IsAlwaysEnabled(t.cataloger)
}

// Catalog constructs and runs the package cataloger, applying the same post-processing a scan does (FoundBy, CPE
// generation, license content rules, file ownership, compliance, etc).
func (t Task) Catalog(ctx context.Context, resolver file.Resolver) ([]pkg.Package, []artifact.Relationship, error) {
	// ponytail: always syft's default cataloging config, take one as an argument once tasks can come from a CreateSBOMConfig
	return task.CatalogPackages(ctx, task.DefaultCatalogingFactoryConfig(), resolver, t.cataloger)
}

// SelectCatalogerTasks returns matching tasks without constructing catalogers.
func SelectCatalogerTasks(tasks []Task, selection cataloging.SelectionRequest) ([]Task, error) {
	catalogers := make([]pkg.Cataloger, 0, len(tasks))
	tasksByName := make(map[string]Task, len(tasks))
	for _, catalogerTask := range tasks {
		catalogers = append(catalogers, catalogerTask.cataloger)
		tasksByName[catalogerTask.Name()] = catalogerTask
	}

	selected, _, _, err := task.SelectPackageCatalogers(catalogers, nil, selection)
	if err != nil {
		return nil, err
	}

	result := make([]Task, 0, len(selected))
	for _, c := range selected {
		result = append(result, tasksByName[c.Name()])
	}
	return result, nil
}

// ListCatalogers returns the package cataloger names a scan of the given source would run with this configuration.
// The source only needs enough metadata to pick default selection tags, e.g.
// source.Description{Metadata: source.ImageMetadata{}} or source.Description{Metadata: source.DirectoryMetadata{}}.
func ListCatalogers(config *syft.CreateSBOMConfig, src source.Description) ([]string, error) {
	tasks, err := selectedConfigTasks(config, src)
	if err != nil {
		return nil, err
	}

	names := make([]string, 0, len(tasks))
	for _, catalogerTask := range tasks {
		names = append(names, catalogerTask.Name())
	}
	sort.Strings(names)
	return names, nil
}

// CatalogerInfo returns the capabilities.yaml entries for the package catalogers a scan of the given source would run
// with this configuration. Catalogers without an entry (e.g. custom catalogers) are omitted; ListCatalogers includes
// them. See ListCatalogers for what the source needs to contain.
func CatalogerInfo(config *syft.CreateSBOMConfig, src source.Description) ([]capabilities.CatalogerEntry, error) {
	names, err := ListCatalogers(config, src)
	if err != nil {
		return nil, err
	}

	entries, err := PackageCatalogerCapabilities()
	if err != nil {
		return nil, err
	}

	selected := strset.New(names...)
	var result []capabilities.CatalogerEntry
	for _, entry := range entries {
		if selected.Has(entry.Name) {
			result = append(result, entry)
		}
	}
	return result, nil
}

func selectedConfigTasks(config *syft.CreateSBOMConfig, src source.Description) ([]Task, error) {
	if config == nil {
		return nil, fmt.Errorf("create SBOM config is nil")
	}

	selected, err := task.SelectConfigPackageCatalogers(config, src)
	if err != nil {
		return nil, err
	}

	result := make([]Task, 0, len(selected))
	for _, c := range selected {
		result = append(result, Task{cataloger: c})
	}
	return result, nil
}
