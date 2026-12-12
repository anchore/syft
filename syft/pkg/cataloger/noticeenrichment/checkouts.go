package noticeenrichment

import (
	"path"
	"path/filepath"
	"strings"

	"github.com/anchore/syft/syft/pkg"
)

// checkoutDirs returns resolver-relative directories .../checkouts/<name> inferred from package locations.
// Entries matching p.Name (case-insensitive) are listed first.
func checkoutDirs(p pkg.Package) []string {
	var preferred, other []string
	seen := make(map[string]struct{})

	for _, loc := range p.Locations.ToUnorderedSlice() {
		root, segment := checkoutRootFromLocalPath(loc.LocalPath())
		if root == "" {
			continue
		}
		if _, ok := seen[root]; ok {
			continue
		}
		seen[root] = struct{}{}
		if strings.EqualFold(segment, p.Name) {
			preferred = append(preferred, root)
		} else {
			other = append(other, root)
		}
	}

	return append(preferred, other...)
}

// enrichmentCheckoutDirs lists directories to search for LICENSE files, including
// checkouts/<p.Name> even when package locations omit a checkouts/ segment (common
// when scanning a flat SourcePackages/checkouts tree).
func enrichmentCheckoutDirs(p pkg.Package) []string {
	var preferred, other []string
	seen := make(map[string]struct{})

	add := func(bucket *[]string, dir string) {
		dir = strings.TrimPrefix(filepath.ToSlash(path.Clean(dir)), "/")
		if dir == "" || dir == "." {
			return
		}
		if _, ok := seen[dir]; ok {
			return
		}
		seen[dir] = struct{}{}
		*bucket = append(*bucket, dir)
	}

	add(&preferred, p.Name)
	add(&preferred, path.Join("checkouts", p.Name))

	for _, dir := range checkoutDirs(p) {
		_, segment := checkoutRootFromLocalPath(dir)
		if strings.EqualFold(segment, p.Name) {
			add(&preferred, dir)
		} else {
			add(&other, dir)
		}
	}

	return append(preferred, other...)
}

func checkoutRootFromLocalPath(localPath string) (checkoutDir, segment string) {
	localPath = strings.TrimPrefix(filepath.ToSlash(path.Clean(localPath)), "/")
	if localPath == "." || localPath == "" {
		return "", ""
	}

	parts := strings.Split(localPath, "/")
	for i, seg := range parts {
		if seg != "checkouts" || i+1 >= len(parts) {
			continue
		}
		segment = parts[i+1]
		checkoutDir = path.Join(parts[:i+2]...)
		return checkoutDir, segment
	}
	return "", ""
}
