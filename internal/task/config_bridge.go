package task

import (
	"github.com/anchore/syft/syft/pkg"
	"github.com/anchore/syft/syft/source"
)

// these are wired up by the syft package so that syft/exp can select and run package catalogers exactly as CreateSBOM
// does without widening the stable syft API. The config argument must be a *syft.CreateSBOMConfig.
var (
	SelectConfigPackageCatalogers func(config any, src source.Description) ([]pkg.Cataloger, error)
	ConfigCatalogingFactoryConfig func(config any) (CatalogingFactoryConfig, error)
)
