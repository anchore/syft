package noticeenrichment

import (
	"context"
	"strings"

	"github.com/anchore/syft/syft/file"
	"github.com/anchore/syft/syft/pkg"
	"github.com/anchore/syft/syft/pkg/cataloger/internal/licenses"
)

// enrichCopyright sets p.NoticeFilesystem.CopyrightText from LICENSE evidence when non-empty.
func enrichCopyright(ctx context.Context, resolver file.Resolver, p pkg.Package) pkg.Package {
	if hasNoticeCopyrightText(p) {
		return p
	}

	text := copyrightTextFromLicenseSet(p.Licenses)
	if text == "" {
		text = copyrightTextFromCheckoutDirs(ctx, resolver, p)
	}
	if text == "" {
		return p
	}

	p.NoticeFilesystem = &pkg.NoticeFilesystemMetadata{CopyrightText: text}
	return p
}

func hasNoticeCopyrightText(p pkg.Package) bool {
	return p.NoticeFilesystem != nil && strings.TrimSpace(p.NoticeFilesystem.CopyrightText) != ""
}

func copyrightTextFromLicenseSet(s pkg.LicenseSet) string {
	var parts []string
	seen := make(map[string]struct{})
	for _, lic := range s.ToSlice() {
		if strings.TrimSpace(lic.Contents) == "" {
			continue
		}
		chunk := extractCopyrightLines(lic.Contents)
		if chunk == "" {
			continue
		}
		if _, ok := seen[chunk]; ok {
			continue
		}
		seen[chunk] = struct{}{}
		parts = append(parts, chunk)
	}
	return strings.Join(parts, copyrightNoticeSeparator)
}

func copyrightTextFromCheckoutDirs(ctx context.Context, resolver file.Resolver, p pkg.Package) string {
	for _, dir := range enrichmentCheckoutDirs(p) {
		found := licenses.FindInDirs(ctx, resolver, dir)
		if chunk := copyrightTextFromLicenseSet(pkg.NewLicenseSet(found...)); chunk != "" {
			return chunk
		}
	}
	return ""
}

// extractCopyrightLines collects lines that look like copyright notices from license file text.
func extractCopyrightLines(text string) string {
	var out []string
	seen := make(map[string]struct{})
	for _, line := range strings.Split(text, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			continue
		}
		if !looksLikeCopyrightLine(trimmed) {
			continue
		}
		if _, ok := seen[trimmed]; ok {
			continue
		}
		seen[trimmed] = struct{}{}
		out = append(out, trimmed)
	}
	return strings.Join(out, copyrightNoticeSeparator)
}

// copyrightNoticeSeparator joins multiple notices for one SPDX field (Markdown table friendly).
const copyrightNoticeSeparator = "; "

func looksLikeCopyrightLine(s string) bool {
	if strings.HasPrefix(s, "©") {
		return true
	}
	lower := strings.ToLower(s)
	if strings.HasPrefix(lower, "(c)") {
		return true
	}
	// Title-case "Copyright" only — rejects GPL boilerplate like "copyright on the Program".
	if !strings.HasPrefix(s, "Copyright") {
		return false
	}
	rest := strings.TrimPrefix(s, "Copyright")
	if rest == "" {
		return false
	}
	switch rest[0] {
	case ' ', '(', '©', ':':
		return true
	default:
		return false
	}
}
