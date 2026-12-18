package pkg

import "strings"

// NoticeFilesystemMetadata holds optional Notice-oriented data from post-catalog filesystem enrichment.
type NoticeFilesystemMetadata struct {
	// CopyrightText is SPDX package copyrightText material extracted from LICENSE files (best effort).
	CopyrightText string `json:"copyrightText,omitempty"`
}

// NoticeCopyrightText returns trimmed copyright text from Notice enrichment, or empty.
func (p Package) NoticeCopyrightText() string {
	if p.NoticeFilesystem == nil {
		return ""
	}
	return strings.TrimSpace(p.NoticeFilesystem.CopyrightText)
}
