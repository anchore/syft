package pkgconfig

import (
	"github.com/anchore/syft/syft/pkg"
	"github.com/anchore/syft/syft/pkg/cataloger/generic"
)

func NewPackageCataloger() pkg.Cataloger {
	return generic.NewCataloger("pkg-config-cataloger").
		WithParserByGlobs(parsePkgConfig, "**/*.pc")
}
