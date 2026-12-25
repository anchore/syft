package cpegenerate

import (
	"strings"

	"github.com/anchore/syft/syft/pkg"
)

// Composer package names are of the form "<vendor>/<package>" (e.g.
// "symfony/translation"). The vendor segment is the closest thing to a CPE
// vendor in the metadata, and NVD records these packages with the package
// segment as the product (e.g. cpe:2.3:a:symfony:translation). Using the full
// name for either field produces CPEs with an escaped slash
// (cpe:2.3:a:symfony\/translation:symfony\/translation) that can never match.
func candidateVendorsForPHPComposer(p pkg.Package) fieldCandidateSet {
	vendors := newFieldCandidateSet()

	vendor, product := parseComposerName(p.Name)
	if vendor != "" {
		vendors.addValue(vendor)
	}
	if product != "" {
		// as with other ecosystems, the product name is also a plausible vendor
		vendors.addValue(product)
	}

	return vendors
}

func candidateProductsForPHPComposer(p pkg.Package) fieldCandidateSet {
	products := newFieldCandidateSet()

	vendor, product := parseComposerName(p.Name)
	if product != "" {
		products.addValue(product)
	}
	if vendor != "" && product != "" {
		// some projects are recorded in NVD under a vendor-prefixed product
		// name, so also try "<vendor>-<package>" as a product candidate
		products.addValue(vendor + "-" + product)
	}

	return products
}

// parseComposerName splits a Composer package name into its vendor and
// package segments, mirroring how the composer PURL is constructed: any
// additional segments are joined into the package name with hyphens.
func parseComposerName(name string) (vendor, product string) {
	fields := strings.Split(name, "/")
	switch len(fields) {
	case 0:
		return "", ""
	case 1:
		return "", fields[0]
	case 2:
		return fields[0], fields[1]
	default:
		return fields[0], strings.Join(fields[1:], "-")
	}
}
