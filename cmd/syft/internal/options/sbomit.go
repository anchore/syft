package options

import (
	"github.com/anchore/clio"
	"github.com/anchore/syft/syft/cataloging"
)

type sbomitConfig struct {
	Enable       bool                `json:"enable" yaml:"enable" mapstructure:"enable"`
	Attestations []string            `json:"attestations" yaml:"attestations" mapstructure:"attestations"`
	Prune        bool                `json:"prune" yaml:"prune" mapstructure:"prune"`
	Accept       map[string][]string `json:"accept" yaml:"accept" mapstructure:"accept"`
}

var _ interface {
	clio.FieldDescriber
} = (*sbomitConfig)(nil)

func (o *sbomitConfig) DescribeFields(descriptions clio.FieldDescriptionSet) {
	descriptions.Add(&o.Enable, `enrich the SBOM using in-toto/witness attestations`)
	descriptions.Add(&o.Attestations, `attestations to use: paths or globs (all attestations in the scan target if empty)`)
	descriptions.Add(&o.Prune, `remove packages the attestations do not corroborate within ecosystems sbomit can resolve`)
	descriptions.Add(&o.Accept, `kinds of attestation evidence that are individually enough to add package, defined per package manager. Default rules: ('*': [path], npm: [path, download])`)
}

func (o sbomitConfig) ToSBOMitConfig() cataloging.SBOMitConfig {
	return cataloging.SBOMitConfig{
		Enabled:      o.Enable,
		Attestations: o.Attestations,
		Prune:        o.Prune,
		Accept:       o.Accept,
	}
}

func defaultSBOMit() sbomitConfig {
	// Accept stays empty: the defaults are applied under the user's entries by SBOMitConfig.AcceptRules.
	// Prefilling it here would let a configured accept map replace them wholesale.
	return sbomitConfig{}
}
