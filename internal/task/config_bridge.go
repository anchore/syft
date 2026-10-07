package task

import "github.com/anchore/syft/syft/source"

// SelectConfigCatalogerTasks is wired up by the syft package so that syft/exp can select package catalogers exactly
// as CreateSBOM does without widening the stable syft API. The config argument must be a *syft.CreateSBOMConfig.
var SelectConfigCatalogerTasks func(config any, src source.Description) (CatalogerTasks, error)
