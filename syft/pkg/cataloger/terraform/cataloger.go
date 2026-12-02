package terraform

import (
	"github.com/anchore/syft/syft/pkg"
	"github.com/anchore/syft/syft/pkg/cataloger/generic"
)

// NewLockCataloger returns a cataloger for .terraform.lock.hcl files that uses the default configuration.
func NewLockCataloger() pkg.Cataloger {
	return NewLockCatalogerWithConfig(DefaultCatalogerConfig())
}

// NewLockCatalogerWithConfig returns a cataloger for .terraform.lock.hcl files that uses the given configuration.
func NewLockCatalogerWithConfig(cfg CatalogerConfig) pkg.Cataloger {
	lr := newTerraformLicenseResolver(cfg)
	return generic.NewCataloger("terraform-lock-cataloger").
		WithParserByGlobs(lr.parseTerraformLock, "**/.terraform.lock.hcl")
}
