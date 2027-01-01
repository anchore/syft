package cyclonedxutil

import (
	"slices"

	"github.com/CycloneDX/cyclonedx-go"

	"github.com/anchore/syft/internal/relationship"
	"github.com/anchore/syft/syft/artifact"
	"github.com/anchore/syft/syft/format/internal/cyclonedxutil/helpers"
	"github.com/anchore/syft/syft/pkg"
	"github.com/anchore/syft/syft/sbom"
)

// options for which of the files owned by a package are listed on its component
const (
	AllOwnedFiles         = "all"
	OverlappingOwnedFiles = "overlapping" // only the files that another package was found by
	NoOwnedFiles          = "none"
)

// addOwnedFiles lists the selected files owned by each package in the properties of its component.
func addOwnedFiles(bom *cyclonedx.BOM, s sbom.SBOM, selection string) {
	files := selectOwnedFiles(s, selection)
	properties := map[string][]cyclonedx.Property{}
	for p := range s.Artifacts.Packages.Enumerate() {
		if paths := files[p.ID()]; len(paths) > 0 {
			properties[helpers.DeriveBomRef(p)] = helpers.EncodeProperties(paths, "syft:metadata:files")
		}
	}
	for i := range *bom.Components {
		c := &(*bom.Components)[i]
		if owned := properties[c.BOMRef]; len(owned) > 0 && c.Properties != nil {
			*c.Properties = append(*c.Properties, owned...)
		}
	}
}

// selectOwnedFiles returns the selected files owned by each package, sorted and without duplicates.
func selectOwnedFiles(s sbom.SBOM, selection string) map[artifact.ID][]string {
	files := map[artifact.ID][]string{}
	if selection == NoOwnedFiles {
		return files
	}

	for _, r := range s.Relationships {
		if r.Type == artifact.OwnershipByFileOverlapRelationship && r.From != nil {
			files[r.From.ID()] = append(files[r.From.ID()], relationship.OverlappingFiles(r)...)
		}
	}

	if selection == AllOwnedFiles {
		// keep the overlapping files: they hold the real path when the package manager lists a file through a symlink
		for p := range s.Artifacts.Packages.Enumerate() {
			if owner, ok := p.Metadata.(pkg.FileOwner); ok {
				files[p.ID()] = append(files[p.ID()], owner.OwnedFiles()...)
			}
		}
	}

	for id, paths := range files {
		slices.Sort(paths)
		// an empty path is not encoded, and decoding stops at the first missing index
		files[id] = slices.DeleteFunc(slices.Compact(paths), func(path string) bool { return path == "" })
	}
	return files
}
