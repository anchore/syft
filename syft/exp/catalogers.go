package exp

import (
	"context"
	"fmt"
	"sort"

	internalcaps "github.com/anchore/syft/internal/capabilities"
	"github.com/anchore/syft/internal/task"
	"github.com/anchore/syft/syft"
	"github.com/anchore/syft/syft/artifact"
	"github.com/anchore/syft/syft/cataloging"
	"github.com/anchore/syft/syft/exp/capabilities"
	"github.com/anchore/syft/syft/file"
	"github.com/anchore/syft/syft/pkg"
	"github.com/anchore/syft/syft/source"
)

// SelectablePackageCataloger is a decorator that returns the given package cataloger with additional selection tags
// (the cataloger name and the "package" tag are always included) for use with SelectPackageCatalogers. Decorating an
// already selectable cataloger merges the tags rather than nesting decorators. Selection only sees these tags on the
// returned value, so wrapping it in another pkg.Cataloger hides them; apply your own wrappers before decorating.
func SelectablePackageCataloger(c pkg.Cataloger, tags ...string) pkg.Cataloger {
	return task.SelectablePackageCataloger(c, tags...)
}

// LazyPackageCataloger is a decorator that returns a package cataloger that answers Name without constructing
// anything and only calls the factory when Catalog is called (once per call).
func LazyPackageCataloger(name string, factory func() pkg.Cataloger) pkg.Cataloger {
	return task.LazyPackageCataloger(name, factory)
}

// AlwaysEnabled is a decorator that returns the given package cataloger marked so that SelectPackageCatalogers never
// removes it.
func AlwaysEnabled(c pkg.Cataloger) pkg.Cataloger {
	return task.AlwaysEnabled(c)
}

// SelectPackageCatalogers returns the catalogers matching the selection request without constructing any of them.
// Always-enabled catalogers are appended after the selected ones.
func SelectPackageCatalogers(catalogers []pkg.Cataloger, selection cataloging.SelectionRequest) ([]pkg.Cataloger, error) {
	selected, _, _, err := task.SelectPackageCatalogers(catalogers, nil, selection)
	return selected, err
}

// SelectedPackageCatalogers returns the package catalogers (not yet constructed) a scan of the given source would run
// with this configuration. The source only needs enough metadata to pick default selection tags, e.g.
// source.Description{Metadata: source.ImageMetadata{}} or source.Description{Metadata: source.DirectoryMetadata{}}.
func SelectedPackageCatalogers(config *syft.CreateSBOMConfig, src source.Description) ([]pkg.Cataloger, error) {
	if config == nil {
		return nil, fmt.Errorf("create SBOM config is nil")
	}
	return task.SelectConfigPackageCatalogers(config, src)
}

// CatalogPackages runs the package cataloger and applies the same post-processing CreateSBOM does (FoundBy, CPE
// generation, license content rules, file ownership, compliance, etc). Calling Catalog on a cataloger directly returns
// raw results, as it does for every syft cataloger.
//
// The config is required because post-processing is driven by it (e.g. DataGeneration, Licenses, Compliance,
// Relationships). Pass the same config given to SelectedPackageCatalogers, otherwise the results will not match what
// CreateSBOM would produce for that config.
func CatalogPackages(ctx context.Context, config *syft.CreateSBOMConfig, resolver file.Resolver, c pkg.Cataloger) ([]pkg.Package, []artifact.Relationship, error) {
	if config == nil {
		return nil, nil, fmt.Errorf("create SBOM config is nil")
	}
	cfg, err := task.ConfigCatalogingFactoryConfig(config)
	if err != nil {
		return nil, nil, err
	}
	return task.CatalogPackages(ctx, cfg, resolver, c)
}

// ListCatalogers returns the sorted package cataloger names a scan of the given source would run with this
// configuration. See SelectedPackageCatalogers for what the source needs to contain.
func ListCatalogers(config *syft.CreateSBOMConfig, src source.Description) ([]string, error) {
	selected, err := SelectedPackageCatalogers(config, src)
	if err != nil {
		return nil, err
	}

	names := make([]string, 0, len(selected))
	for _, c := range selected {
		names = append(names, c.Name())
	}
	sort.Strings(names)
	return names, nil
}

// CatalogerInfo returns the capabilities of the package catalogers a scan of the given source would run with this
// configuration, sorted by name (see PackageCatalogerCapabilities). Catalogers that can't be described (e.g. custom
// catalogers that don't implement capabilities.Provider) are omitted; ListCatalogers includes them. See
// SelectedPackageCatalogers for what the source needs to contain.
func CatalogerInfo(config *syft.CreateSBOMConfig, src source.Description) ([]capabilities.CatalogerEntry, error) {
	selected, err := SelectedPackageCatalogers(config, src)
	if err != nil {
		return nil, err
	}

	// surface a broken capabilities.yaml as an error rather than an empty result
	if _, err := internalcaps.Packages(); err != nil {
		return nil, fmt.Errorf("unable to load package cataloger capabilities: %w", err)
	}

	var result []capabilities.CatalogerEntry
	for _, c := range selected {
		if entry, ok := PackageCatalogerCapabilities(c); ok {
			result = append(result, entry)
		}
	}
	sort.Slice(result, func(i, j int) bool {
		return result[i].Name < result[j].Name
	})
	return result, nil
}
