package exp

import (
	"fmt"
	"sort"

	internalcaps "github.com/anchore/syft/internal/capabilities"
	"github.com/anchore/syft/internal/task"
	"github.com/anchore/syft/syft"
	"github.com/anchore/syft/syft/exp/capabilities"
	"github.com/anchore/syft/syft/pkg"
	"github.com/anchore/syft/syft/source"
)

// LazyPackageCatalogerConfig holds the optional settings for LazyPackageCataloger. Build it with
// DefaultLazyPackageCatalogerConfig and its With methods; the fields are unexported so that only the builders, which
// keep the config valid, can set them.
type LazyPackageCatalogerConfig struct {
	capabilities *capabilities.CatalogerEntry
}

// DefaultLazyPackageCatalogerConfig returns a config with nothing set, the same as passing nil to LazyPackageCataloger.
func DefaultLazyPackageCatalogerConfig() *LazyPackageCatalogerConfig {
	return &LazyPackageCatalogerConfig{}
}

// WithCapabilities describes the cataloger with a copy of the given entry, so it implements capabilities.Provider
// (reported under the cataloger's name) without being constructed.
func (c *LazyPackageCatalogerConfig) WithCapabilities(entry capabilities.CatalogerEntry) *LazyPackageCatalogerConfig {
	e := internalcaps.CloneCatalogerEntry(entry)
	c.capabilities = &e
	return c
}

// LazyPackageCataloger returns a package cataloger that answers Name without constructing anything. Add it to a scan
// like any other cataloger, e.g. with
// CreateSBOMConfig.WithCatalogers(pkgcataloging.NewCatalogerReference(LazyPackageCataloger(...), tags)), so that
// listing and describing the configured catalogers never constructs it.
//
// The config is optional (nil means nothing set) and is read once here, so changing it afterwards does not affect the
// returned cataloger. Without capabilities in the config the cataloger is listed but not described.
//
// Within a scan the factory is called once, on first use, and that instance is reused for the scan root and every
// nested archive, so a cataloger that keeps state must not assume a fresh instance per archive. Each scan constructs
// its own. Calling Catalog directly, outside a scan, calls the factory every time.
func LazyPackageCataloger(name string, factory func() pkg.Cataloger, cfg *LazyPackageCatalogerConfig) pkg.Cataloger {
	if cfg != nil && cfg.capabilities != nil {
		return task.DescribedLazyPackageCataloger(name, *cfg.capabilities, factory)
	}
	return task.LazyPackageCataloger(name, factory)
}

// SelectedPackageCatalogers returns the package catalogers (not yet constructed) a scan of the given source would run
// with this configuration, including catalogers added with CreateSBOMConfig.WithCatalogers. A nil config means the
// defaults, as with CreateSBOM, and a config a scan would reject returns the same error. The source only needs
// enough metadata to pick default selection tags, e.g. source.Description{Metadata: source.ImageMetadata{}} or
// source.Description{Metadata: source.DirectoryMetadata{}}. When nested archive cataloging is enabled the scan also
// runs an archive task that re-runs these catalogers inside each archive; that task is not listed itself.
//
// Every returned cataloger implements capabilities.Provider (see PackageCatalogerCapabilities). Calling Catalog on one
// returns raw results, as it does for every syft cataloger; use CreateSBOM for scan results. Returned catalogers are
// built with the config they were selected from and are meant for listing and describing, not for adding to another
// config.
func SelectedPackageCatalogers(config *syft.CreateSBOMConfig, src source.Description) ([]pkg.Cataloger, error) {
	return task.SelectConfigPackageCatalogers(config, src)
}

// ListPackageCatalogers returns the sorted package cataloger names a scan of the given source would run with this
// configuration. See SelectedPackageCatalogers for what the source needs to contain and how archives are handled.
func ListPackageCatalogers(config *syft.CreateSBOMConfig, src source.Description) ([]string, error) {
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

// SelectedPackageCatalogerCapabilities returns the capabilities of the package catalogers a scan of the given source
// would run with this configuration, sorted by name. Entries are the capability definitions as written: conditions
// (e.g. "only when network access is enabled") are not evaluated against the config. Catalogers that can't be
// described (custom catalogers that don't implement capabilities.Provider, or lazy ones without capabilities in their config) are
// omitted; ListPackageCatalogers includes them. See SelectedPackageCatalogers for what the source needs to contain.
func SelectedPackageCatalogerCapabilities(config *syft.CreateSBOMConfig, src source.Description) ([]capabilities.CatalogerEntry, error) {
	selected, err := SelectedPackageCatalogers(config, src)
	if err != nil {
		return nil, err
	}

	// surface a broken capabilities.yaml as an error rather than an empty result
	if _, err := internalcaps.LoadDocument(); err != nil {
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
