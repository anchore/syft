// in-toto/SBOMit task to enrich package information based on an in-toto attestation.

package task

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/sbomit/sbomit/pkg/resolve"

	"github.com/anchore/syft/internal"
	intFile "github.com/anchore/syft/internal/file"
	"github.com/anchore/syft/internal/log"
	"github.com/anchore/syft/internal/sbomsync"
	"github.com/anchore/syft/syft/artifact"
	"github.com/anchore/syft/syft/cataloging"
	"github.com/anchore/syft/syft/file"
	"github.com/anchore/syft/syft/pkg"
	"github.com/anchore/syft/syft/sbom"
)

const Attestations = "attestations"

// Default globs for in-toto attestations
var attestationGlobs = []string{
	"**/*.intoto.json",
	"**/*.intoto.jsonl",
	"**/*.attestation.json",
	"**/*.dsse.json",
	"**/*.att",
}

func NewSBOMitTask(factoryCfg CatalogingFactoryConfig, cfg cataloging.SBOMitConfig) Task {
	fn := func(ctx context.Context, resolver file.Resolver, builder sbomsync.Builder) error {
		attestations, err := findAttestations(resolver, cfg.Attestations)
		if err != nil {
			return err
		}

		log.Debugf("sbomit: found %d attestation(s)", len(attestations))

		a := newReconciler(factoryCfg, cfg, resolver, builder)

		resolvedAny := false

		for _, att := range attestations {
			loc := att.location
			log.Debugf("sbomit: parsing attestation %s", loc.RealPath)
			data, err := att.read()
			if err != nil {
				// An attestation the user named must be usable.
				if att.explicit {
					return fmt.Errorf("sbomit: unable to read attestation %q: %w", loc.RealPath, err)
				}
				log.WithFields("path", loc.RealPath, "error", err).Warn("sbomit: unable to read attestation")
				continue
			}

			result, err := resolve.Resolve(data, resolve.Options{})
			if err != nil {
				if att.explicit {
					return fmt.Errorf("sbomit: unable to resolve attestation %q: %w", loc.RealPath, err)
				}
				log.WithFields("path", loc.RealPath, "error", err).Warn("sbomit: unable to resolve attestation")
				continue
			}
			resolvedAny = true

			if loc.FileSystemID == file.ExternalFileSystemID {
				// the file digest cataloger only reads the scan target, so an external attestation is digested here
				a.addDigests(ctx, loc, data)
			}
			a.reconcile(loc, result)
		}

		if cfg.Prune && resolvedAny {
			a.prune()
		}

		return nil
	}

	return NewTask("sbomit", fn)
}

// attestationReconciler holds the shared state for one sbomit run.
type attestationReconciler struct {
	factoryCfg CatalogingFactoryConfig
	rules      map[string][]string // evidence kinds accepted per package manager (see SBOMitConfig.AcceptRules)
	resolver   file.Resolver
	builder    sbomsync.Builder
	accessor   sbomsync.Accessor

	// for pruning: the packages an attestation corroborates with evidence the rules accept
	corroborated map[artifact.ID]struct{}
}

func newReconciler(factoryCfg CatalogingFactoryConfig, cfg cataloging.SBOMitConfig, resolver file.Resolver, builder sbomsync.Builder) *attestationReconciler {
	return &attestationReconciler{
		factoryCfg:   factoryCfg,
		rules:        cfg.AcceptRules(),
		resolver:     resolver,
		builder:      builder,
		accessor:     builder.(sbomsync.Accessor),
		corroborated: make(map[artifact.ID]struct{}),
	}
}

// reconcile applies an attestation's packages to the SBOM:
//
//	Current, Attestation -> Action
//	A@X, A@X -> Add an attested-by edge from every existing A@X to the attestation.
//	---, A@X -> Add a new package, if the rules accept its evidence. Its attestation location gives it
//	            evident-by {primary}, and it gets an attested-by edge too.
//	A@X, A@Y -> Same as above: both versions are kept, and the attested-by edge says which one the build used.
//
// Attested-by edges record every observation, but only evidence the rules accept adds a package or keeps one from
// being pruned.
func (r *attestationReconciler) reconcile(loc file.Location, result *resolve.Result) {
	for _, p := range result.Packages {
		accepted := accepts(r.rules, p)

		existing := r.findPackages(p)
		// Add a new package if no package with this (name, version, type) exists.
		if len(existing) == 0 {
			if !accepted {
				log.Debugf("sbomit:   [-] %s @ %s (evidence not accepted by rules)", p.Name, p.Version)
				continue
			}
			added := r.addNewPackage(loc, p)
			r.corroborated[added.ID()] = struct{}{}
			log.Debugf("sbomit:   [+] %s @ %s", p.Name, p.Version)
			continue
		}

		// If (name, version, type) already exists, record that the attestation observed each package node.
		for _, e := range existing {
			r.addAttestedBy(loc, e, p)
			if accepted {
				r.corroborated[e.ID()] = struct{}{}
			}
			log.Debugf("sbomit:   [~] %s @ %s", e.Name, e.Version)
		}
	}
}

// addDigests records the digests of an attestation's contents with the configured file hashers, as the file digest
// cataloger would for a file in the scan target.
func (r *attestationReconciler) addDigests(ctx context.Context, loc file.Location, data []byte) {
	files := r.factoryCfg.FilesConfig
	if files.Selection == file.NoFilesSelection || len(files.Hashers) == 0 {
		return
	}
	digests, err := intFile.NewDigestsFromFile(ctx, io.NopCloser(bytes.NewReader(data)), files.Hashers)
	if err != nil {
		log.WithFields("path", loc.RealPath, "error", err).Warn("sbomit: unable to digest attestation")
		return
	}
	r.accessor.WriteToSBOM(func(s *sbom.SBOM) {
		mergeInto(&s.Artifacts.FileDigests, map[file.Coordinates][]file.Digest{loc.Coordinates: digests})
	})
}

// attestationInput is an attestation to resolve and where it came from.
type attestationInput struct {
	location file.Location
	read     func() ([]byte, error)
	explicit bool // explicitly passed instead of scanned in-tree
}

// Returns the configured attestations. Can be explicitly provided attestation paths (possibly out-of-tree),
// otherwise lists all files found in target.
func findAttestations(resolver file.Resolver, paths []string) ([]attestationInput, error) {
	// Used for In scan target paths (explicit paths or default)
	inTarget := func(explicit bool, globs ...string) ([]attestationInput, error) {
		locations, err := resolver.FilesByGlob(globs...)
		if err != nil {
			return nil, err
		}

		inputs := make([]attestationInput, 0, len(locations))
		for _, loc := range locations {
			inputs = append(inputs, attestationInput{
				location: loc,
				read: func() ([]byte, error) {
					rdr, err := resolver.FileContentsByLocation(loc)
					if err != nil {
						return nil, err
					}
					defer internal.CloseAndLogError(rdr, loc.RealPath)
					return readAttestation(rdr)
				},
				explicit: explicit,
			})
		}
		return inputs, nil
	}

	if len(paths) == 0 {
		return inTarget(false, attestationGlobs...)
	}

	// Look up each explicit path
	var inputs []attestationInput
	for _, p := range paths {
		patterns := []string{p}
		if !strings.HasPrefix(p, "/") && !strings.HasPrefix(p, "**") {
			// paths in the scan target are absolute: a relative path or glob is taken from the scan root too
			patterns = append(patterns, "/"+p)
		}
		found, err := inTarget(true, patterns...)
		if err != nil {
			return nil, err
		}
		if len(found) > 0 {
			inputs = append(inputs, found...)
			continue
		}

		// Out of scan tree paths are read as-is, so a glob must match within the scan target.
		if strings.ContainsAny(p, "*?[{") {
			return nil, fmt.Errorf("sbomit: attestation glob %q matched no files in the scan target", p)
		}

		// Out of scan tree path
		abs, err := filepath.Abs(p)
		if err != nil {
			return nil, err
		}
		inputs = append(inputs, attestationInput{
			location: file.NewExternalLocation(p),
			read: func() ([]byte, error) {
				f, err := os.Open(abs)
				if err != nil {
					return nil, err
				}
				defer internal.CloseAndLogError(f, abs)
				return readAttestation(f)
			},
			explicit: true,
		})
	}

	return inputs, nil
}

// maxAttestationBytes bounds how much of an attestation is read. Witness attestations record every file a build
// touched, so they can be large, but not this large.
const maxAttestationBytes = 256 * 1024 * 1024

// readAttestation reads an attestation, failing rather than truncating one larger than maxAttestationBytes.
func readAttestation(r io.Reader) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(r, maxAttestationBytes+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxAttestationBytes {
		return nil, fmt.Errorf("attestation is larger than %d bytes", maxAttestationBytes)
	}
	return data, nil
}

// Check whether a package conforms to configured acceptance rules for required evidence.
func accepts(accept map[string][]string, p resolve.Package) bool {
	for _, e := range p.Evidence {
		kinds, ok := accept[e.PkgMgr]
		if !ok {
			kinds = accept["*"]
		}

		isPath := e.Source == resolve.SourcePath
		isDownload := e.Source == resolve.SourceNetwork && e.Artifact

		if isPath && slices.Contains(kinds, cataloging.SBOMitPathEvidence) {
			return true
		}
		if isDownload && slices.Contains(kinds, cataloging.SBOMitDownloadEvidence) {
			return true
		}
	}
	return false
}

// Remove packages no attestation corroborates, among the package types sbomit can resolve.
func (r *attestationReconciler) prune() {
	prunable := make(map[pkg.Type]struct{})
	for _, eco := range resolve.Ecosystems() {
		if t := pkg.TypeByName(eco); t != pkg.UnknownPkg {
			prunable[t] = struct{}{}
		}
	}

	var ids []artifact.ID
	r.accessor.ReadFromSBOM(func(s *sbom.SBOM) {
		for p := range s.Artifacts.Packages.Enumerate() {
			if _, ok := prunable[p.Type]; !ok {
				continue
			}
			if _, ok := r.corroborated[p.ID()]; ok {
				continue
			}
			// SBOMit only corroborates packages based on (Name, Version, Type).
			// Don't prune anything that doesn't provide these values.
			if isUnknown(p.Name) || isUnknown(p.Version) {
				continue
			}
			ids = append(ids, p.ID())
			log.Debugf("sbomit:   [x] %s @ %s (%s, not in any attestation)", p.Name, p.Version, p.Type)
		}
	})

	if len(ids) > 0 {
		r.builder.DeletePackages(ids...)
	}
	log.Debugf("sbomit: pruned %d package(s)", len(ids))
}

// A name or version syft couldn't find: empty, or stubbed under the default compliance rules.
func isUnknown(v string) bool {
	return strings.TrimSpace(v) == "" || v == cataloging.UnknownStubValue
}

// Return the packages already in the SBOM with the given name, version and type.
func (r *attestationReconciler) findPackages(resolvedPackage resolve.Package) []pkg.Package {
	var matches []pkg.Package

	r.accessor.ReadFromSBOM(func(s *sbom.SBOM) {
		for _, p := range s.Artifacts.Packages.PackagesByName(resolvedPackage.Name) {
			if p.Version == resolvedPackage.Version && p.Type == pkg.TypeFromPURL(resolvedPackage.PURL) {
				matches = append(matches, p)
			}
		}
	})

	return matches
}

// Record that the attestation observed a package (whether cataloged or added by SBOMit) through an
// AttestedByRelationship, carrying the attestation's observations of the package.
func (r *attestationReconciler) addAttestedBy(loc file.Location, target pkg.Package, attested resolve.Package) {
	observations := make([]artifact.AttestationObservation, 0, len(attested.Evidence))
	for _, ev := range attested.Evidence {
		observations = append(observations, artifact.AttestationObservation{
			Source:   string(ev.Source),
			PkgMgr:   ev.PkgMgr,
			Artifact: ev.Artifact,
			Location: ev.Location, // path as the build recorded it, or the URL for network evidence
			Digests:  toDigests(ev.Digests),
		})
	}

	metadata := artifact.AttestedByMetadata{Observations: observations}
	if digests := toDigests(attested.Digests); len(digests) > 0 {
		metadata.ArtifactDigest = &digests[0]
	}

	r.builder.AddRelationships(artifact.Relationship{
		From: target,
		To:   loc.Coordinates,
		Type: artifact.AttestedByRelationship,
		Data: metadata,
	})
}

// Add a package described by an attestation, and return it as added.
func (r *attestationReconciler) addNewPackage(loc file.Location, p resolve.Package) pkg.Package {
	syftPkg := pkg.Package{
		Name:    p.Name,
		Version: p.Version,
		FoundBy: "sbomit",
		Locations: file.NewLocationSet(
			loc.WithAnnotation(pkg.EvidenceAnnotationKey, pkg.PrimaryEvidenceAnnotation),
		),
		Language: pkg.LanguageFromPURL(p.PURL),
		Type:     pkg.TypeFromPURL(p.PURL),
		PURL:     p.PURL,
	}
	syftPkg.SetID()

	// finalize package details (e.g. to add CPEs, license, etc.) just like it's done for regular catalogers' packages.
	pkgs, relationships := finalizePkgCatalogerResults(r.factoryCfg, r.resolver, "sbomit", []pkg.Package{syftPkg}, nil)
	syftPkg = pkgs[0]
	r.builder.AddPackages(syftPkg)
	r.builder.AddRelationships(relationships...)

	// the primary evidence location already yields evident-by {primary} to the attestation
	r.addAttestedBy(loc, syftPkg, p)
	return syftPkg
}

func toDigests(digests []resolve.Digest) []artifact.AttestationDigest {
	result := make([]artifact.AttestationDigest, 0, len(digests))
	for _, d := range digests {
		result = append(result, artifact.AttestationDigest{
			Algorithm: d.Algorithm,
			Value:     d.Value,
		})
	}
	return result
}
