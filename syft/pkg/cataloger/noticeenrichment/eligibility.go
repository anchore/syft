package noticeenrichment

import (
	"path"
	"path/filepath"
	"strings"

	"github.com/anchore/syft/syft/license"
	"github.com/anchore/syft/syft/pkg"
)

// needsFilesystemLicenseEnrichment reports whether post-catalog filesystem license
// enrichment should run for p (Notice-oriented; best effort).
func needsFilesystemLicenseEnrichment(p pkg.Package) bool {
	if p.Licenses.Empty() {
		return true
	}
	if !spdxLicenseDeclaredWouldBeNoAssertion(p) {
		return false
	}
	if licensesMisattributedForCheckouts(p) {
		return true
	}
	return spdxLicenseDeclaredWouldBeNoAssertion(p)
}

// spdxLicenseDeclaredWouldBeNoAssertion mirrors SPDX declared: only license.Declared
// with a usable SPDX expression counts toward licenseDeclared.
func spdxLicenseDeclaredWouldBeNoAssertion(p pkg.Package) bool {
	for _, l := range p.Licenses.ToSlice() {
		if l.Type != license.Declared {
			continue
		}
		if strings.TrimSpace(l.SPDXExpression) != "" {
			return false
		}
	}
	return true
}

// licensesMisattributedForCheckouts is true when the package maps to checkouts/<name>
// but no license evidence path lies under that checkout root.
func licensesMisattributedForCheckouts(p pkg.Package) bool {
	if p.Licenses.Empty() {
		return false
	}
	if root := preferredCheckoutDir(p); root != "" {
		for _, l := range p.Licenses.ToSlice() {
			for _, loc := range l.Locations.ToUnorderedSlice() {
				if licensePathUnderCheckout(loc.LocalPath(), root) {
					return false
				}
			}
		}
		return true
	}
	return licensesMisattributedByPackageNamePaths(p)
}

func licensesMisattributedByPackageNamePaths(p pkg.Package) bool {
	if p.Name == "" {
		return false
	}
	for _, l := range p.Licenses.ToSlice() {
		for _, loc := range l.Locations.ToUnorderedSlice() {
			if licensePathMentionsPackageName(loc.LocalPath(), p.Name) {
				return false
			}
		}
	}
	return true
}

func packageLocationsSuggestRelativeLicenseSearch(p pkg.Package) bool {
	locs := p.Locations.ToUnorderedSlice()
	if len(locs) == 0 {
		return true
	}
	for _, loc := range locs {
		if licensePathMentionsPackageName(loc.LocalPath(), p.Name) {
			return true
		}
	}
	return false
}

func licensePathMentionsPackageName(localPath, name string) bool {
	localPath = strings.TrimPrefix(filepath.ToSlash(path.Clean(localPath)), "/")
	needle := "/" + name + "/"
	return strings.Contains(localPath, needle) || strings.HasPrefix(localPath, name+"/")
}

func preferredCheckoutDir(p pkg.Package) string {
	for _, root := range checkoutDirs(p) {
		_, segment := checkoutRootFromLocalPath(filepath.ToSlash(root))
		if segment == "" {
			segment = path.Base(root)
		}
		if strings.EqualFold(segment, p.Name) {
			return root
		}
	}
	return ""
}

func licensePathUnderCheckout(localPath, checkoutRoot string) bool {
	localPath = strings.TrimPrefix(filepath.ToSlash(path.Clean(localPath)), "/")
	checkoutRoot = strings.TrimPrefix(filepath.ToSlash(path.Clean(checkoutRoot)), "/")
	if checkoutRoot == "" {
		return false
	}
	return localPath == checkoutRoot || strings.HasPrefix(localPath, checkoutRoot+"/")
}

func asDeclaredLicenseSet(s pkg.LicenseSet) pkg.LicenseSet {
	licenses := s.ToSlice()
	if len(licenses) == 0 {
		return s
	}
	out := make([]pkg.License, len(licenses))
	for i, l := range licenses {
		l.Type = license.Declared
		out[i] = l
	}
	return pkg.NewLicenseSet(out...)
}
