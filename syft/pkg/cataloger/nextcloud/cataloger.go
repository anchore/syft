package nextcloud

import (
	"github.com/anchore/syft/syft/pkg"
	"github.com/anchore/syft/syft/pkg/cataloger/generic"
)

// NewAppCataloger finds installed Nextcloud PHP apps, including those in custom app directories.
func NewAppCataloger() pkg.Cataloger {
	return generic.NewCataloger("nextcloud-app-cataloger").
		WithParserByGlobs(parseAppInfo, "**/appinfo/info.xml")
}
