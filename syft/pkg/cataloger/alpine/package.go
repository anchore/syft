package alpine

import (
	"context"
	"strings"

	"github.com/scylladb/go-set/strset"

	"github.com/anchore/packageurl-go"
	"github.com/anchore/syft/syft/file"
	"github.com/anchore/syft/syft/license"
	"github.com/anchore/syft/syft/linux"
	"github.com/anchore/syft/syft/pkg"
)

func newPackage(ctx context.Context, d parsedData, release *linux.Release, dbLocation file.Location) pkg.Package {
	licenseStrings := parseLicenses(d.License)

	p := pkg.Package{
		Name:      d.Package,
		Version:   d.Version,
		Locations: file.NewLocationSet(dbLocation.WithAnnotation(pkg.EvidenceAnnotationKey, pkg.PrimaryEvidenceAnnotation)),
		Licenses:  pkg.NewLicenseSet(pkg.NewLicensesFromLocationWithContext(ctx, dbLocation, licenseStrings...)...),
		PURL:      packageURL(d.ApkDBEntry, release),
		Type:      pkg.ApkPkg,
		Metadata:  d.ApkDBEntry,
	}

	p.SetID()

	return p
}

// parseLicenses keeps valid SPDX license expressions intact and falls back to splitting
// non-SPDX APK license fields (such as legacy space-separated lists or expressions containing
// non-SPDX identifiers like "Public-Domain") into individual license values while dropping
// SPDX conjunction operators and grouping parentheses.
func parseLicenses(raw string) []string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil
	}

	if _, err := license.ParseExpression(raw); err == nil {
		return []string{raw}
	}

	fields := strings.Fields(raw)
	var values []string
	seen := strset.New()

	for i := 0; i < len(fields); i++ {
		tok := trimGroupingParens(fields[i])
		if tok == "" || isLicenseOperator(tok) {
			continue
		}

		// Keep a trailing "WITH <exception>" clause paired with its license unless the
		// preceding token closed a parenthesized group.
		if !strings.HasSuffix(fields[i], ")") && i+2 < len(fields) && isWithOperator(fields[i+1]) {
			if exc := trimGroupingParens(fields[i+2]); exc != "" && !isLicenseOperator(exc) {
				tok = tok + " WITH " + exc
				i += 2
			}
		}

		if seen.Has(tok) {
			continue
		}
		seen.Add(tok)
		values = append(values, tok)
	}

	return values
}

func isLicenseOperator(tok string) bool {
	return strings.EqualFold(tok, "AND") || strings.EqualFold(tok, "OR") || isWithOperator(tok)
}

func isWithOperator(tok string) bool {
	return strings.EqualFold(tok, "WITH")
}

// trimGroupingParens strips outer grouping parentheses from a token without disturbing
// balanced parentheses embedded inside a license name (such as "osf-1990(variant)").
func trimGroupingParens(s string) string {
	s = strings.TrimLeft(s, "(")
	for strings.HasSuffix(s, ")") && strings.Count(s, ")") > strings.Count(s, "(") {
		s = strings.TrimSuffix(s, ")")
	}
	return s
}

// packageURL returns the PURL for the specific Alpine package (see https://github.com/package-url/purl-spec)
func packageURL(m pkg.ApkDBEntry, distro *linux.Release) string {
	if distro == nil {
		return ""
	}

	qualifiers := map[string]string{
		pkg.PURLQualifierArch: m.Architecture,
	}

	if m.OriginPackage != m.Package {
		qualifiers[pkg.PURLQualifierUpstream] = m.OriginPackage
	}

	return packageurl.NewPackageURL(
		packageurl.TypeAlpine,
		strings.ToLower(distro.ID),
		m.Package,
		m.Version,
		pkg.PURLQualifiers(
			qualifiers,
			distro,
		),
		"",
	).ToString()
}
