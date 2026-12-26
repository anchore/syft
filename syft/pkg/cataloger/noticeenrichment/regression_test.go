package noticeenrichment

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	intLicenses "github.com/anchore/syft/internal/licenses"
	"github.com/anchore/syft/syft/cataloging"
	"github.com/anchore/syft/syft/file"
	"github.com/anchore/syft/syft/format/common/spdxhelpers"
	"github.com/anchore/syft/syft/format/spdxtagvalue"
	"github.com/anchore/syft/syft/internal/fileresolver"
	"github.com/anchore/syft/syft/license"
	"github.com/anchore/syft/syft/pkg"
	"github.com/anchore/syft/syft/sbom"
	"github.com/anchore/syft/syft/source"
)

// spdxPackageSummary is a stable, small snapshot of SPDX package fields for regression tests.
type spdxPackageSummary struct {
	Name            string `json:"name"`
	Version         string `json:"version"`
	LicenseDeclared string `json:"licenseDeclared"`
	CopyrightText   string `json:"copyrightText"`
	NoticeCopyright string `json:"noticeCopyright"`
}

func TestRegression_noticeFilesystemEnrichment_flagOff_spdxUnchanged(t *testing.T) {
	resolver := fileresolver.NewFromUnindexedDirectory("testdata")
	ctx := context.TODO()
	scanner, err := intLicenses.NewDefaultScanner()
	require.NoError(t, err)
	ctx = intLicenses.SetContextLicenseScanner(ctx, scanner)

	catalog := regressionTestCatalog(t, resolver)
	before := spdxPackageSummaries(t, catalog)

	ApplyFilesystemEnrichment(ctx, cataloging.DefaultNoticeConfig(), resolver, catalog)
	afterDefault := spdxPackageSummaries(t, catalog)
	require.Equal(t, before, afterDefault, "default notice config must not change SPDX-facing fields")

	catalog2 := regressionTestCatalog(t, resolver)
	cfg := cataloging.DefaultNoticeConfig()
	cfg.FilesystemEnrichment.Copyright = true
	ApplyFilesystemEnrichment(ctx, cfg, resolver, catalog2)
	afterCopyrightOnly := spdxPackageSummaries(t, catalog2)
	require.Equal(t, before, afterCopyrightOnly, "copyright without enabled must not change SPDX-facing fields")

	goldenPath := filepath.Join("testdata", "regression-flag-off-spdx-summaries.json")
	if os.Getenv("UPDATE_NOTICE_REGRESSION_GOLDEN") != "" {
		writeGolden(t, goldenPath, before)
	}
	golden := readGolden(t, goldenPath)
	require.Equal(t, golden, before)

	catalogTV := regressionTestCatalog(t, resolver)
	tvBefore := spdxTagValueCopyrightByPackage(t, regressionSBOM(catalogTV))
	ApplyFilesystemEnrichment(ctx, cataloging.DefaultNoticeConfig(), resolver, catalogTV)
	tvAfter := spdxTagValueCopyrightByPackage(t, regressionSBOM(catalogTV))
	require.Equal(t, tvBefore, tvAfter, "SPDX tag-value PackageCopyrightText must be unchanged when enrichment is off")
}

func regressionTestCatalog(t *testing.T, resolver file.Resolver) *pkg.Collection {
	t.Helper()
	catalog := pkg.NewCollection()

	p1 := pkg.Package{Name: "swift-concurrency-extras", Version: "1.0.0", Type: pkg.SwiftPkg}
	locs, err := resolver.FilesByPath("checkouts/swift-concurrency-extras/Sources/dummy.txt")
	require.NoError(t, err)
	p1.Locations = file.NewLocationSet(locs[0].WithAnnotation(pkg.EvidenceAnnotationKey, pkg.PrimaryEvidenceAnnotation))
	p1.SetID()
	catalog.Add(p1)

	p2 := pkg.Package{Name: "other-pkg", Version: "2.0.0", Type: pkg.SwiftPkg}
	p2.Licenses = pkg.NewLicenseSet(pkg.License{
		SPDXExpression: "MIT",
		Value:          "MIT",
		Type:           license.Declared,
	})
	p2.SetID()
	catalog.Add(p2)

	return catalog
}

func regressionSBOM(catalog *pkg.Collection) sbom.SBOM {
	return sbom.SBOM{
		Artifacts: sbom.Artifacts{Packages: catalog},
		Source:    source.Description{Name: "regression-test"},
		Descriptor: sbom.Descriptor{
			Name:    "syft",
			Version: "test",
		},
	}
}

func spdxPackageSummaries(t *testing.T, catalog *pkg.Collection) []spdxPackageSummary {
	t.Helper()
	s := regressionSBOM(catalog)
	doc := spdxhelpers.ToFormatModel(s)
	var out []spdxPackageSummary
	for _, p := range catalog.Sorted() {
		declared := ""
		copyright := ""
		for _, sp := range doc.Packages {
			if sp.PackageName == p.Name && sp.PackageVersion == p.Version {
				declared = sp.PackageLicenseDeclared
				copyright = sp.PackageCopyrightText
				break
			}
		}
		out = append(out, spdxPackageSummary{
			Name:            p.Name,
			Version:         p.Version,
			LicenseDeclared: declared,
			CopyrightText:   copyright,
			NoticeCopyright: p.NoticeCopyrightText(),
		})
	}
	return out
}

func readGolden(t *testing.T, path string) []spdxPackageSummary {
	t.Helper()
	b, err := os.ReadFile(path)
	require.NoError(t, err)
	var out []spdxPackageSummary
	require.NoError(t, json.Unmarshal(b, &out))
	return out
}

func writeGolden(t *testing.T, path string, summaries []spdxPackageSummary) {
	t.Helper()
	b, err := json.MarshalIndent(summaries, "", "  ")
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(path, b, 0o644))
}

func spdxTagValueCopyrightByPackage(t *testing.T, s sbom.SBOM) map[string]string {
	t.Helper()
	enc, err := spdxtagvalue.NewFormatEncoderWithConfig(spdxtagvalue.DefaultEncoderConfig())
	require.NoError(t, err)
	var buf bytes.Buffer
	require.NoError(t, enc.Encode(&buf, s))

	out := make(map[string]string)
	var curName string
	for _, line := range strings.Split(buf.String(), "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "PackageName: ") {
			curName = strings.TrimPrefix(line, "PackageName: ")
			continue
		}
		if strings.HasPrefix(line, "PackageCopyrightText: ") && curName != "" {
			out[curName] = strings.TrimPrefix(line, "PackageCopyrightText: ")
		}
	}
	return out
}
