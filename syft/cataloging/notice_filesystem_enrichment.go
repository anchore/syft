package cataloging

// NoticeConfig groups Notice-oriented SBOM enrichment options (default off).
type NoticeConfig struct {
	FilesystemEnrichment NoticeFilesystemEnrichmentSettings `json:"filesystem-enrichment" yaml:"filesystem-enrichment" mapstructure:"filesystem-enrichment"`
}

// NoticeFilesystemEnrichmentSettings controls optional post-catalog enrichment of package
// licenses (and optionally copyright) from filesystem evidence. Intended for Notice /
// SBOM workflows; default off.
type NoticeFilesystemEnrichmentSettings struct {
	Enabled   bool `json:"enabled" yaml:"enabled" mapstructure:"enabled"`
	Copyright bool `json:"copyright" yaml:"copyright" mapstructure:"copyright"`
}

func DefaultNoticeConfig() NoticeConfig {
	return NoticeConfig{
		FilesystemEnrichment: DefaultNoticeFilesystemEnrichmentSettings(),
	}
}

func DefaultNoticeFilesystemEnrichmentSettings() NoticeFilesystemEnrichmentSettings {
	return NoticeFilesystemEnrichmentSettings{
		Enabled:   false,
		Copyright: false,
	}
}
