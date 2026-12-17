package task

import (
	"github.com/anchore/syft/syft/pkg"
	"github.com/anchore/syft/syft/source"
)

// SelectConfigPackageCatalogers is wired up by the syft package so that syft/exp can select package catalogers exactly
// as CreateSBOM does without widening the stable syft API. The config argument must be a *syft.CreateSBOMConfig.
var SelectConfigPackageCatalogers func(config any, src source.Description) ([]pkg.Cataloger, error)
