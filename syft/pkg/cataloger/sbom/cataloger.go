/*
Package sbom provides a concrete Cataloger implementation for capturing packages embedded within SBOM files.
*/
package sbom

import (
	"bytes"
	"context"
	"fmt"
	"io"

	"github.com/anchore/syft/internal/log"
	"github.com/anchore/syft/syft/artifact"
	"github.com/anchore/syft/syft/file"
	"github.com/anchore/syft/syft/format"
	"github.com/anchore/syft/syft/pkg"
	"github.com/anchore/syft/syft/pkg/cataloger/generic"
	"github.com/anchore/syft/syft/pkg/cataloger/internal/embeddedsbom"
)

const catalogerName = "sbom-cataloger"

// NewCataloger returns a new SBOM cataloger object loaded from saved SBOM JSON.
func NewCataloger() pkg.Cataloger {
	return generic.NewCataloger(catalogerName).
		WithParserByGlobs(parseSBOM,
			"**/*.syft.json",
			"**/*.bom.*",
			"**/*.bom",
			"**/bom",
			"**/*.sbom.*",
			"**/*.sbom",
			"**/sbom",
			"**/*.cdx.*",
			"**/*.cdx",
			"**/*.spdx.*",
			"**/*.spdx",
		)
}

func parseSBOM(_ context.Context, _ file.Resolver, _ *generic.Environment, reader file.LocationReadCloser) ([]pkg.Package, []artifact.Relationship, error) {
	readSeeker, err := adaptToReadSeeker(reader)
	if err != nil {
		return nil, nil, fmt.Errorf("unable to read SBOM file %q: %w", reader.FullNestedPath(), err)
	}
	s, _, _, err := format.Decode(readSeeker)
	if err != nil {
		return nil, nil, err
	}

	if s == nil {
		log.WithFields("path", reader.FullNestedPath()).Trace("file is not an SBOM")
		return nil, nil, nil
	}

	var pkgs []pkg.Package
	var relationships []artifact.Relationship

	// the ids a decoder reads off a document, an SPDX element id or a CycloneDX bom-ref,
	// only have to be unique within that document. Two SBOMs in one scan can therefore
	// carry the same id for different packages, and a package collection keyed by id
	// would merge them and report one of them with the licenses of both. Keep a map from
	// the decoded id so the relationships below still point at the package reported here.
	rekeyed := make(map[artifact.ID]pkg.Package)

	for _, p := range s.Artifacts.Packages.Sorted() {
		decodedID := p.ID()

		// replace all locations on the package with the location of the SBOM file.
		// Why not keep the original list of locations? Since the "locations" field is meant to capture
		// where there is evidence of this file, and the catalogers have not run against any file other than,
		// the SBOM, this is the only location that is relevant for this cataloger.
		p.Locations = file.NewLocationSet(
			reader.WithAnnotation(pkg.EvidenceAnnotationKey, pkg.PrimaryEvidenceAnnotation),
		)
		p.FoundBy = catalogerName

		// derive the id from the package itself and the SBOM it was found in, the way every
		// other cataloger does, rather than keeping the one scoped to the document.
		p.SetID()
		rekeyed[decodedID] = p

		pkgs = append(pkgs, p)
		relationships = append(relationships, artifact.Relationship{
			From: p,
			To:   reader.Coordinates,
			Type: artifact.DescribedByRelationship,
		})
	}

	for _, r := range embeddedsbom.Relationships(s.Relationships) {
		r.From = rekeyedEndpoint(r.From, rekeyed)
		r.To = rekeyedEndpoint(r.To, rekeyed)
		relationships = append(relationships, r)
	}

	return pkgs, relationships, nil
}

// rekeyedEndpoint returns the package this cataloger reports for a relationship endpoint
// decoded from the SBOM, so that the relationship refers to the re-keyed package rather
// than the one carrying the document's own id. Endpoints that are not packages, such as
// files, are returned unchanged.
func rekeyedEndpoint(endpoint artifact.Identifiable, rekeyed map[artifact.ID]pkg.Package) artifact.Identifiable {
	p, ok := endpoint.(pkg.Package)
	if !ok {
		return endpoint
	}
	if rp, exists := rekeyed[p.ID()]; exists {
		return rp
	}
	return endpoint
}

func adaptToReadSeeker(reader io.Reader) (io.ReadSeeker, error) {
	// with the stereoscope API and default file.Resolver implementation here in syft, odds are very high that
	// the underlying reader is already a ReadSeeker, so we can just return it as-is. We still want to
	if rs, ok := reader.(io.ReadSeeker); ok {
		return rs, nil
	}

	log.Debug("SBOM cataloger reader is not a ReadSeeker, reading entire SBOM into memory")

	var buff bytes.Buffer
	_, err := io.Copy(&buff, reader) //nolint:gocritic // buffering to ReadSeeker
	return bytes.NewReader(buff.Bytes()), err
}
