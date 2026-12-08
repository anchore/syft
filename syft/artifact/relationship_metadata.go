package artifact

// Payloads carried in Relationship.Data. Each relationship type gets its own payload shape. The relationship type
// determines how the payload gets decoded in (see internal/relationshipmetadata).

// EvidentByMetadata is the payload of an evident-by relationship
type EvidentByMetadata struct {
	// Kind is the role of the file as evidence: "primary" or "supporting" (see pkg.EvidenceAnnotationKey).
	Kind string `json:"kind"`
}

// FileOwnershipOverlapMetadata is the payload of an ownership-by-file-overlap relationship.
type FileOwnershipOverlapMetadata struct {
	// Files are the paths the parent package claims that the child package was found by.
	Files []string `json:"files"`
}

// AttestedByMetadata is the payload of an attested-by relationship
type AttestedByMetadata struct {
	// ArtifactDigest is the digest of the package's artifact (e.g. a wheel or crate)
	ArtifactDigest *AttestationDigest `json:"artifactDigest,omitempty"`

	// Observations are every SBOMit observation in the attestation that identifies a package.
	Observations []AttestationObservation `json:"observations"`
}

// AttestationObservation is a single observation within an attestation that identifies a package.
type AttestationObservation struct {
	// Source is how the package was observed: "path" (a file the build touched) or "network" (a request the
	// build made).
	Source string `json:"source"`

	// PkgMgr is the package manager for which the observation was made (e.g. "pip", "npm", "cargo").
	PkgMgr string `json:"pkgMgr"`

	// Artifact is set when the observation is of the package's artifact itself (e.g. the downloaded wheel).
	Artifact bool `json:"artifact,omitempty"`

	// Location is the path as the build recorded it, or the URL for network observations. Paths are from the
	// build environment and are not expected to resolve within the scanned source.
	Location string `json:"location"`

	// Digests are the digests the attestation recorded for the observed file or artifact.
	Digests []AttestationDigest `json:"digests,omitempty"`
}

// AttestationDigest is a digest as an attestation recorded it. It has the same shape as file.Digest, which this
// package cannot use (syft/file imports syft/artifact).
type AttestationDigest struct {
	// Algorithm is the hash algorithm (e.g. "sha256").
	Algorithm string `json:"algorithm"`

	// Value is the hexadecimal digest.
	Value string `json:"value"`
}
