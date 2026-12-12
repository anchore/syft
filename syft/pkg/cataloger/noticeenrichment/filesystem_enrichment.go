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
		if !p.Licenses.Empty() {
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
}

type replacement struct {
	oldID artifact.ID
	pkg   pkg.Package
}

func enrichPackage(ctx context.Context, resolver file.Resolver, p pkg.Package) pkg.Package {
	if !p.Licenses.Empty() {
		return p
	}

	p = licenses.RelativeToPackage(ctx, resolver, p)
	if !p.Licenses.Empty() {
		return p
	}

	for _, dir := range checkoutDirs(p) {
		found := licenses.FindInDirs(ctx, resolver, dir)
		if len(found) == 0 {
			continue
		}
		p.Licenses = pkg.NewLicenseSet(found...)
		return p
	}

	return p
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
