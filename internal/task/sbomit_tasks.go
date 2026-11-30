// in-toto/SBOMit task to enrich package information based on an in-toto attestation.

package task

import (
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/sbomit/sbomit/pkg/resolve"

	"github.com/anchore/syft/internal/log"
	"github.com/anchore/syft/internal/sbomsync"
	"github.com/anchore/syft/syft/artifact"
	"github.com/anchore/syft/syft/cataloging"
	"github.com/anchore/syft/syft/file"
	"github.com/anchore/syft/syft/pkg"
	"github.com/anchore/syft/syft/sbom"
)

// Default globs for in-toto attestations
var attestationGlobs = []string{
	"**/*.intoto.json",
	"**/*.intoto.jsonl",
	"**/*.attestation.json",
	"**/*.dsse.json",
	"**/*.att",
}

func NewSBOMitTask(factoryCfg CatalogingFactoryConfig, cfg cataloging.SBOMitConfig) Task {
	fn := func(_ context.Context, resolver file.Resolver, builder sbomsync.Builder) error {
		attestations, err := findAttestations(resolver, cfg.Attestations)
		if err != nil {
			return err
		}

		log.Debugf("sbomit: found %d attestation(s)", len(attestations))

		accessor := builder.(sbomsync.Accessor)
		rules := cfg.AcceptRules()

		// for pruning: the packages an attestation corroborates
		corroborated := make(map[artifact.ID]struct{})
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

			// Current, Attestation -> Action
			// A@X, A@X -> Add an evident-by attestation edge to every existing Node.
			// ---, A@X -> Add a new package entry, if the rules accept its evidence.
			// A@X, A@Y -> Same as above, leaving the cataloged one untouched.
			//
			// Evident-by edges record every observation, but only evidence the rules accept adds a package
			// or keeps one from being pruned.
			for _, p := range result.Packages {
				accepted := accepts(rules, p)

				existing := findPackages(accessor, p)
				// Add a new package if no package with this (name, version, type) exists.
				if len(existing) == 0 {
					if !accepted {
						log.Debugf("sbomit:   [-] %s @ %s (evidence not accepted by rules)", p.Name, p.Version)
						continue
					}
					added := addNewPackage(factoryCfg, resolver, builder, loc, p)
					corroborated[added.ID()] = struct{}{}
					log.Debugf("sbomit:   [+] %s @ %s", p.Name, p.Version)
					continue
				}

				// If (name, version, type) already exists, add agreement relationship to each package node.
				for _, e := range existing {
					addAttestationEvidence(builder, loc, e, p)
					if accepted {
						corroborated[e.ID()] = struct{}{}
					}
					log.Debugf("sbomit:   [~] %s @ %s", e.Name, e.Version)
				}
			}
		}

		if cfg.Prune && resolvedAny {
			prune(accessor, builder, corroborated)
		}

		return nil
	}

	return NewTask("sbomit", fn)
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
					defer rdr.Close()
					return io.ReadAll(rdr)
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
		found, err := inTarget(true, p)
		if err != nil {
			return nil, err
		}
		if len(found) > 0 {
			inputs = append(inputs, found...)
			continue
		}

		// Out of scan tree path
		abs, err := filepath.Abs(p)
		if err != nil {
			return nil, err
		}
		inputs = append(inputs, attestationInput{
			// TODO: Better way to add files that are out of scan target. Similar to the decision needed
			// for file paths listed by evidence added by attestations (absolute path for now).
			location: file.NewLocation(abs),
			read:     func() ([]byte, error) { return os.ReadFile(abs) },
			explicit: true,
		})
	}

	return inputs, nil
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
func prune(accessor sbomsync.Accessor, builder sbomsync.Builder, corroborated map[artifact.ID]struct{}) {
	prunable := make(map[pkg.Type]struct{})
	for _, eco := range resolve.Ecosystems() {
		if t := pkg.TypeByName(eco); t != pkg.UnknownPkg {
			prunable[t] = struct{}{}
		}
	}

	var ids []artifact.ID
	accessor.ReadFromSBOM(func(s *sbom.SBOM) {
		for p := range s.Artifacts.Packages.Enumerate() {
			if _, ok := prunable[p.Type]; !ok {
				continue
			}
			if _, ok := corroborated[p.ID()]; ok {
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
		builder.DeletePackages(ids...)
	}
	log.Debugf("sbomit: pruned %d package(s)", len(ids))
}

// A name or version syft couldn't find: empty, or stubbed under the default compliance rules.
func isUnknown(v string) bool {
	return strings.TrimSpace(v) == "" || v == cataloging.UnknownStubValue
}

// Return the packages already in the SBOM with the given name, version and type.
func findPackages(accessor sbomsync.Accessor, resolvedPackage resolve.Package) []pkg.Package {
	var matches []pkg.Package

	accessor.ReadFromSBOM(func(s *sbom.SBOM) {
		for _, p := range s.Artifacts.Packages.PackagesByName(resolvedPackage.Name) {
			if p.Version == resolvedPackage.Version && p.Type == pkg.TypeFromPURL(resolvedPackage.PURL) {
				matches = append(matches, p)
			}
		}
	})

	return matches
}

// Record that the attestation is evidence for a package (whether cataloged or added by SBOMit) through an
// EvidentByRelationship, carrying the attestation's evidence and digests for the package.
func addAttestationEvidence(builder sbomsync.Builder, loc file.Location, target pkg.Package, attested resolve.Package) {
	evidenceData := make([]map[string]any, 0, len(attested.Evidence))
	for _, ev := range attested.Evidence {
		evidenceData = append(evidenceData, map[string]any{
			"source":   string(ev.Source),
			"pkgMgr":   ev.PkgMgr,
			"location": ev.Location, // Path as witness recorded it, or the URL for network evidence.
			"artifact": ev.Artifact,
			"digests":  digestData(ev.Digests),
		})
	}

	builder.AddRelationships(artifact.Relationship{
		From: target,
		To:   loc.Coordinates,
		Type: artifact.EvidentByRelationship,
		Data: map[string]any{
			"kind":     "in-toto-attestation",
			"evidence": evidenceData,
		},
	})
}

// Add a package described by an attestation, and return it as added.
func addNewPackage(cfg CatalogingFactoryConfig, resolver file.Resolver, builder sbomsync.Builder, loc file.Location, p resolve.Package) pkg.Package {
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
	pkgs, relationships := finalizePkgCatalogerResults(cfg, resolver, "sbomit", []pkg.Package{syftPkg}, nil)
	syftPkg = pkgs[0]
	builder.AddPackages(syftPkg)
	builder.AddRelationships(relationships...)

	addAttestationEvidence(builder, loc, syftPkg, p)
	return syftPkg
}

func digestData(digests []resolve.Digest) []map[string]string {
	result := make([]map[string]string, 0, len(digests))
	for _, d := range digests {
		result = append(result, map[string]string{
			"algorithm": d.Algorithm,
			"value":     d.Value,
		})
	}
	return result
}
