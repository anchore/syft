package options

import (
	"github.com/anchore/clio"
	"github.com/anchore/syft/syft/cataloging"
)

type noticeConfig struct {
	FilesystemEnrichment noticeFilesystemEnrichmentConfig `json:"filesystem-enrichment" yaml:"filesystem-enrichment" mapstructure:"filesystem-enrichment"`
}

type noticeFilesystemEnrichmentConfig cataloging.NoticeFilesystemEnrichmentSettings

var _ interface {
	clio.FieldDescriber
} = (*noticeFilesystemEnrichmentConfig)(nil)

func (o *noticeFilesystemEnrichmentConfig) DescribeFields(descriptions clio.FieldDescriptionSet) {
	descriptions.Add(&o.Enabled, `enrich packages with empty licenses from LICENSE files near primary evidence and under checkouts/<name>/ (Notice-oriented, best effort)`)
	descriptions.Add(&o.Copyright, `when filesystem enrichment is enabled, populate SPDX copyrightText from LICENSE files (best effort)`)
}

func defaultNoticeConfig() noticeConfig {
	def := cataloging.DefaultNoticeConfig()
	return noticeConfig{
		FilesystemEnrichment: noticeFilesystemEnrichmentConfig(def.FilesystemEnrichment),
	}
}

func (cfg noticeConfig) ToNoticeConfig() cataloging.NoticeConfig {
	return cataloging.NoticeConfig{
		FilesystemEnrichment: cataloging.NoticeFilesystemEnrichmentSettings(cfg.FilesystemEnrichment),
	}
}

func (cfg *Catalog) addNoticeFlags(flags clio.FlagSet) {
	flags.BoolVarP(
		&cfg.Notice.FilesystemEnrichment.Enabled,
		"notice-filesystem-enrichment",
		"",
		"enrich packages with empty licenses from on-disk LICENSE files (Notice-oriented, best effort)",
	)
	flags.BoolVarP(
		&cfg.Notice.FilesystemEnrichment.Copyright,
		"notice-filesystem-enrichment-copyright",
		"",
		"with notice-filesystem-enrichment, also fill SPDX copyrightText from LICENSE files",
	)
}
