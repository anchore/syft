package noticeenrichment

import (
	"context"

	"github.com/anchore/syft/syft/artifact"
	"github.com/anchore/syft/syft/cataloging"
	"github.com/anchore/syft/syft/file"
	"github.com/anchore/syft/syft/pkg"
	"github.com/anchore/syft/syft/pkg/cataloger/internal/licenses"
)

// ApplyFilesystemEnrichment mutates catalog in place when notice filesystem enrichment is enabled.
func ApplyFilesystemEnrichment(ctx context.Context, cfg cataloging.NoticeConfig, resolver file.Resolver, catalog *pkg.Collection) {
	if !cfg.FilesystemEnrichment.Enabled || catalog == nil || resolver == nil {
		return
	}

	var replacements []replacement
	for p := range catalog.Enumerate() {
		if !needsFilesystemLicenseEnrichment(p) {
			continue
		}
		enriched := enrichPackage(ctx, resolver, p)
		if enriched.Licenses.Empty() {
			continue
		}
		enriched.SetID()
		oldID := p.ID()
		if enriched.ID() == oldID && licenseSetsEqual(p.Licenses, enriched.Licenses) {
			continue
		}
		replacements = append(replacements, replacement{oldID: oldID, pkg: enriched})
	}

	for _, r := range replacements {
		catalog.Delete(r.oldID)
		catalog.Add(r.pkg)
	}

	if cfg.FilesystemEnrichment.Copyright {
		applyCopyrightReplacements(ctx, resolver, catalog)
	}
}

func applyCopyrightReplacements(ctx context.Context, resolver file.Resolver, catalog *pkg.Collection) {
	var replacements []replacement
	for p := range catalog.Enumerate() {
		enriched := enrichCopyright(ctx, resolver, p)
		if enriched.NoticeFilesystem == nil {
			continue
		}
		if p.NoticeFilesystem != nil && p.NoticeFilesystem.CopyrightText == enriched.NoticeFilesystem.CopyrightText {
			continue
		}
		oldID := p.ID()
		replacements = append(replacements, replacement{oldID: oldID, pkg: enriched})
	}

	for _, r := range replacements {
		catalog.Delete(r.oldID)
		catalog.Add(r.pkg)
	}
}

type replacement struct {
	oldID artifact.ID
	pkg   pkg.Package
}

func enrichPackage(ctx context.Context, resolver file.Resolver, p pkg.Package) pkg.Package {
	if !needsFilesystemLicenseEnrichment(p) {
		return p
	}

	original := p
	working := p
	if !working.Licenses.Empty() {
		working.Licenses = pkg.NewLicenseSet()
	}

	for _, dir := range enrichmentCheckoutDirs(working) {
		found := licenses.FindInDirs(ctx, resolver, dir)
		if len(found) == 0 {
			continue
		}
		working.Licenses = asDeclaredLicenseSet(pkg.NewLicenseSet(found...))
		return working
	}

	if packageLocationsSuggestRelativeLicenseSearch(working) {
		working = licenses.RelativeToPackage(ctx, resolver, working)
		if !working.Licenses.Empty() {
			working.Licenses = asDeclaredLicenseSet(working.Licenses)
			return working
		}
	}

	return original
}

func licenseSetsEqual(a, b pkg.LicenseSet) bool {
	if a.Empty() && b.Empty() {
		return true
	}
	if a.Empty() != b.Empty() {
		return false
	}
	an := licenseSPDX(a)
	bn := licenseSPDX(b)
	if len(an) != len(bn) {
		return false
	}
	for i := range an {
		if an[i] != bn[i] {
			return false
		}
	}
	return true
}

func licenseSPDX(s pkg.LicenseSet) []string {
	var out []string
	for _, l := range s.ToSlice() {
		out = append(out, l.SPDXExpression)
	}
	return out
}
