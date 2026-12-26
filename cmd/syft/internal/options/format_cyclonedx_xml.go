package options

import (
	"github.com/anchore/syft/syft/format/cyclonedxxml"
)

type FormatCyclonedxXML struct {
	Pretty     *bool  `yaml:"pretty" json:"pretty" mapstructure:"pretty"`
	OwnedFiles string `yaml:"owned-files" json:"owned-files" mapstructure:"owned-files"`
}

func DefaultFormatCyclonedxXML() FormatCyclonedxXML {
	return FormatCyclonedxXML{
		OwnedFiles: cyclonedxxml.DefaultEncoderConfig().OwnedFiles,
	}
}

func (o FormatCyclonedxXML) config(version string) cyclonedxxml.EncoderConfig {
	var pretty bool
	if o.Pretty != nil {
		pretty = *o.Pretty
	}
	return cyclonedxxml.EncoderConfig{
		Version:    version,
		Pretty:     pretty,
		OwnedFiles: o.OwnedFiles,
	}
}
