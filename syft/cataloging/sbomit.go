package cataloging

// The kinds of attestation evidence that can be accepted for a package.
const (
	SBOMitPathEvidence     = "path"     // an attested file the package owns: it was installed
	SBOMitDownloadEvidence = "download" // the artifact the registry publishes was fetched
)

// Enrichment options for the SBOM from in-toto/witness attestations.
type SBOMitConfig struct {
	// Enabled turns on the SBOMit task.
	Enabled bool

	// List of attestation paths or globs to use for enrichment. Searches inside scan target first, but allows for
	// out of scan target files as well.
	//
	// Default: []
	Attestations []string

	// Remove any cataloged package that is not corroborated by an attestation. Only applicable for packages part of
	// an ecosystem that SBOMit advertises as covered.
	//
	// Default: False
	Prune bool

	// Map of { package_manager -> kinds of evidence to accept } rules.
	// "*" applies to all package manager entries without an explicit value.
	Accept map[string][]string
}

func defaultSBOMitAccept() map[string][]string {
	return map[string][]string{
		// require path evidence by default.
		"*": {SBOMitPathEvidence},
		// npm's node_modules paths carry no version, so the artifact npm downloaded counts too
		"npm": {SBOMitPathEvidence, SBOMitDownloadEvidence},
	}
}

func DefaultSBOMitConfig() SBOMitConfig {
	return SBOMitConfig{}
}

// Returns the rules in effect: the defaults, with each Accept entry replacing the default for its key.
func (c SBOMitConfig) AcceptRules() map[string][]string {
	rules := defaultSBOMitAccept()
	for pkgMgr, kinds := range c.Accept {
		rules[pkgMgr] = kinds
	}
	return rules
}
