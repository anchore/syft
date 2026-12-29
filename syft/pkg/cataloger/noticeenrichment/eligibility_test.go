package noticeenrichment

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/anchore/syft/syft/file"
	"github.com/anchore/syft/syft/license"
	"github.com/anchore/syft/syft/pkg"
)

func Test_licensesMisattributedForCheckouts(t *testing.T) {
	p := pkg.Package{Name: "swift-concurrency-extras"}
	p.Locations = file.NewLocationSet(
		file.NewLocation("SourcePackages/checkouts/swift-concurrency-extras/Sources/Foo.swift"),
	)
	wrongLoc := file.NewLocation("SourcePackages/checkouts/textual/LICENSE")
	p.Licenses = pkg.NewLicenseSet(pkg.License{
		SPDXExpression: "MIT",
		Type:           license.Concluded,
		Locations:      file.NewLocationSet(wrongLoc),
	})
	require.True(t, licensesMisattributedForCheckouts(p))
	require.True(t, needsFilesystemLicenseEnrichment(p))
}

func Test_spdxLicenseDeclaredWouldBeNoAssertion_concludedOnly(t *testing.T) {
	p := pkg.Package{Name: "foo"}
	p.Licenses = pkg.NewLicenseSet(pkg.License{
		SPDXExpression: "MIT",
		Type:           license.Concluded,
	})
	require.True(t, spdxLicenseDeclaredWouldBeNoAssertion(p))
	require.True(t, needsFilesystemLicenseEnrichment(p))
}

func Test_needsFilesystemLicenseEnrichment_hasDeclared(t *testing.T) {
	p := pkg.Package{Name: "foo"}
	p.Licenses = pkg.NewLicenseSet(pkg.License{
		SPDXExpression: "MIT",
		Type:           license.Declared,
	})
	require.False(t, needsFilesystemLicenseEnrichment(p))
}
