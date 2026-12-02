package pkgconfig

import (
	"github.com/anchore/packageurl-go"
	"github.com/anchore/syft/syft/file"
	"github.com/anchore/syft/syft/pkg"
)

func newPkgConfigPackage(p pkgConfigPackage, indexLocation file.Location) pkg.Package {
	out := pkg.Package{
		Name:      p.Name,
		Version:   p.Version,
		PURL:      packageURL(p.Name, p.Version),
		Locations: file.NewLocationSet(indexLocation),
		Type:      pkg.PkgConfigPkg,
		Metadata: pkg.PkgConfigPackage{
			Name:        p.Name,
			Version:     p.Version,
			Description: p.Description,
			URL:         p.URL,
			Requires:    p.Requires,
		},
	}

	out.SetID()

	return out
}

func packageURL(name, version string) string {
	return packageurl.NewPackageURL(
		"pkg-config",
		"",
		name,
		version,
		nil,
		"",
	).ToString()
}
