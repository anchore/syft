package noticeenrichment

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"

	intLicenses "github.com/anchore/syft/internal/licenses"
	"github.com/anchore/syft/syft/cataloging"
	"github.com/anchore/syft/syft/file"
	"github.com/anchore/syft/syft/internal/fileresolver"
	"github.com/anchore/syft/syft/license"
	"github.com/anchore/syft/syft/pkg"
)

func TestApplyFilesystemEnrichment_disabled(t *testing.T) {
	resolver := fileresolver.NewFromUnindexedDirectory("testdata")
	catalog := pkg.NewCollection()
	p := pkg.Package{Name: "swift-concurrency-extras", Version: "1.0.0"}
	locs, err := resolver.FilesByPath("checkouts/swift-concurrency-extras/Sources/dummy.txt")
	require.NoError(t, err)
	p.Locations = file.NewLocationSet(locs[0].WithAnnotation(pkg.EvidenceAnnotationKey, pkg.PrimaryEvidenceAnnotation))
	p.SetID()
	catalog.Add(p)

	ApplyFilesystemEnrichment(context.TODO(), cataloging.NoticeConfig{
		FilesystemEnrichment: cataloging.NoticeFilesystemEnrichmentSettings{Enabled: false},
	}, resolver, catalog)
	require.True(t, catalog.Package(p.ID()).Licenses.Empty())
}

func TestApplyFilesystemEnrichment_checkoutsLicense(t *testing.T) {
	resolver := fileresolver.NewFromUnindexedDirectory("testdata")
	ctx := context.TODO()
	scanner, err := intLicenses.NewDefaultScanner()
	require.NoError(t, err)
	ctx = intLicenses.SetContextLicenseScanner(ctx, scanner)

	catalog := pkg.NewCollection()
	p := pkg.Package{Name: "swift-concurrency-extras", Version: "1.0.0", Type: pkg.SwiftPkg}
	locs, err := resolver.FilesByPath("checkouts/swift-concurrency-extras/Sources/dummy.txt")
	require.NoError(t, err)
	p.Locations = file.NewLocationSet(locs[0].WithAnnotation(pkg.EvidenceAnnotationKey, pkg.PrimaryEvidenceAnnotation))
	p.SetID()
	oldID := p.ID()
	catalog.Add(p)

	cfg := cataloging.NoticeConfig{
		FilesystemEnrichment: cataloging.NoticeFilesystemEnrichmentSettings{Enabled: true},
	}
	ApplyFilesystemEnrichment(ctx, cfg, resolver, catalog)

	got := catalog.Package(oldID)
	if got == nil || got.Licenses.Empty() {
		var found *pkg.Package
		for pp := range catalog.Enumerate() {
			if pp.Name == "swift-concurrency-extras" {
				cp := pp
				found = &cp
				break
			}
		}
		require.NotNil(t, found)
		got = found
	}
	require.False(t, got.Licenses.Empty())
	lic := got.Licenses.ToSlice()[0]
	require.Contains(t, lic.SPDXExpression, "MIT")
	require.Equal(t, "declared", string(lic.Type))
}

func TestApplyFilesystemEnrichment_replacesMisattributedConcluded(t *testing.T) {
	resolver := fileresolver.NewFromUnindexedDirectory("testdata")
	ctx := context.TODO()
	scanner, err := intLicenses.NewDefaultScanner()
	require.NoError(t, err)
	ctx = intLicenses.SetContextLicenseScanner(ctx, scanner)

	catalog := pkg.NewCollection()
	p := pkg.Package{Name: "swift-concurrency-extras", Version: "1.0.0", Type: pkg.SwiftPkg}
	locs, err := resolver.FilesByPath("checkouts/swift-concurrency-extras/Sources/dummy.txt")
	require.NoError(t, err)
	p.Locations = file.NewLocationSet(locs[0].WithAnnotation(pkg.EvidenceAnnotationKey, pkg.PrimaryEvidenceAnnotation))
	p.Licenses = pkg.NewLicenseSet(pkg.License{
		SPDXExpression: "MIT",
		Type:           license.Concluded,
		Locations:      file.NewLocationSet(file.NewLocation("checkouts/other-pkg/LICENSE")),
	})
	p.SetID()
	catalog.Add(p)

	ApplyFilesystemEnrichment(ctx, cataloging.NoticeConfig{
		FilesystemEnrichment: cataloging.NoticeFilesystemEnrichmentSettings{Enabled: true},
	}, resolver, catalog)

	var got *pkg.Package
	for pp := range catalog.Enumerate() {
		if pp.Name == "swift-concurrency-extras" {
			cp := pp
			got = &cp
			break
		}
	}
	require.NotNil(t, got)
	require.False(t, got.Licenses.Empty())
	require.Equal(t, "declared", string(got.Licenses.ToSlice()[0].Type))
}

func TestApplyFilesystemEnrichment_copyright(t *testing.T) {
	resolver := fileresolver.NewFromUnindexedDirectory("testdata")
	ctx := context.TODO()
	scanner, err := intLicenses.NewDefaultScanner()
	require.NoError(t, err)
	ctx = intLicenses.SetContextLicenseScanner(ctx, scanner)

	catalog := pkg.NewCollection()
	p := pkg.Package{Name: "swift-concurrency-extras", Version: "1.0.0", Type: pkg.SwiftPkg}
	locs, err := resolver.FilesByPath("checkouts/swift-concurrency-extras/Sources/dummy.txt")
	require.NoError(t, err)
	p.Locations = file.NewLocationSet(locs[0].WithAnnotation(pkg.EvidenceAnnotationKey, pkg.PrimaryEvidenceAnnotation))
	p.SetID()
	catalog.Add(p)

	ApplyFilesystemEnrichment(ctx, cataloging.NoticeConfig{
		FilesystemEnrichment: cataloging.NoticeFilesystemEnrichmentSettings{
			Enabled:   true,
			Copyright: true,
		},
	}, resolver, catalog)

	var got *pkg.Package
	for pp := range catalog.Enumerate() {
		if pp.Name == "swift-concurrency-extras" {
			cp := pp
			got = &cp
			break
		}
	}
	require.NotNil(t, got)
	require.NotNil(t, got.NoticeFilesystem)
	require.Contains(t, got.NoticeFilesystem.CopyrightText, "Apple Inc.")
}
