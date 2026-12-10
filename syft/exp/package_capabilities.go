package exp

import (
	"fmt"

	internalcaps "github.com/anchore/syft/internal/capabilities"
	"github.com/anchore/syft/syft/exp/capabilities"
	"github.com/anchore/syft/syft/pkg"
)

// AllPackageCatalogerCapabilities returns the capabilities.yaml entries for all of syft's package catalogers, sorted by
// name. Every call returns a fresh copy, so callers may modify the result.
func AllPackageCatalogerCapabilities() ([]capabilities.CatalogerEntry, error) {
	entries, err := internalcaps.Packages()
	if err != nil {
		return nil, fmt.Errorf("unable to load package cataloger capabilities: %w", err)
	}
	return entries, nil
}

// PackageCatalogerCapabilities describes the given package cataloger without constructing it, if it implements
// capabilities.Provider. Every cataloger returned by SelectedPackageCatalogers does: syft's own catalogers answer from
// their capabilities.yaml entry, and catalogers added with CreateSBOMConfig.WithCatalogers answer only if they
// implement capabilities.Provider themselves (as a LazyPackageCataloger configured WithCapabilities does). Anything else returns false. The entry is always reported under the
// cataloger's name.
func PackageCatalogerCapabilities(c pkg.Cataloger) (capabilities.CatalogerEntry, bool) {
	p, ok := c.(capabilities.Provider)
	if !ok {
		return capabilities.CatalogerEntry{}, false
	}
	entry, ok := p.Capabilities()
	if ok {
		entry.Name = c.Name()
	}
	return entry, ok
}
