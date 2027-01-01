package cyclonedxutil

import (
	"fmt"
	"io"
	"slices"

	"github.com/CycloneDX/cyclonedx-go"

	"github.com/anchore/syft/syft/format/common/cyclonedxhelpers"
	"github.com/anchore/syft/syft/sbom"
)

type Encoder struct {
	version    cyclonedx.SpecVersion
	format     cyclonedx.BOMFileFormat
	pretty     bool
	ownedFiles string
}

func NewEncoder(version string, format cyclonedx.BOMFileFormat, pretty bool, ownedFiles string) (Encoder, error) {
	specVersion, err := SpecVersionFromString(version)
	if err != nil {
		return Encoder{}, err
	}
	switch ownedFiles {
	case "", AllOwnedFiles, OverlappingOwnedFiles, NoOwnedFiles: // empty means overlapping
	default:
		return Encoder{}, fmt.Errorf("invalid owned files selection: %q, must be one of: %s, %s, %s", ownedFiles, AllOwnedFiles, OverlappingOwnedFiles, NoOwnedFiles)
	}
	return Encoder{
		version:    specVersion,
		format:     format,
		pretty:     pretty,
		ownedFiles: ownedFiles,
	}, nil
}

func (e Encoder) Encode(writer io.Writer, s sbom.SBOM) error {
	bom := cyclonedxhelpers.ToFormatModel(s)
	addOwnedFiles(bom, s, e.ownedFiles)
	if e.version < cyclonedx.SpecVersion1_6 {
		// cyclonedx-go does not downgrade this 1.6+ reference type for older spec versions
		// (see https://github.com/CycloneDX/cyclonedx-go/issues/291), so drop it rather than emit an invalid document
		dropExternalReferenceType(bom.Components, cyclonedx.ERTypeSourceDistribution)
	}
	enc := cyclonedx.NewBOMEncoder(writer, e.format)
	enc.SetPretty(e.pretty)
	enc.SetEscapeHTML(false)

	return enc.EncodeVersion(bom, e.version)
}

func dropExternalReferenceType(components *[]cyclonedx.Component, refType cyclonedx.ExternalReferenceType) {
	if components == nil {
		return
	}
	for i := range *components {
		c := &(*components)[i]
		dropExternalReferenceType(c.Components, refType)
		if c.ExternalReferences == nil {
			continue
		}
		refs := slices.DeleteFunc(*c.ExternalReferences, func(r cyclonedx.ExternalReference) bool {
			return r.Type == refType
		})
		if len(refs) == 0 {
			c.ExternalReferences = nil
			continue
		}
		c.ExternalReferences = &refs
	}
}
