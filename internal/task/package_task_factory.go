package task

import (
	"context"
	"fmt"
	"path"
	"slices"
	"strings"
	"unicode"

	"github.com/anchore/syft/internal/archive"
	"github.com/anchore/syft/internal/bus"
	"github.com/anchore/syft/internal/log"
	"github.com/anchore/syft/internal/relationship"
	"github.com/anchore/syft/internal/sbomsync"
	"github.com/anchore/syft/syft/artifact"
	"github.com/anchore/syft/syft/cataloging"
	"github.com/anchore/syft/syft/cataloging/pkgcataloging"
	"github.com/anchore/syft/syft/cpe"
	"github.com/anchore/syft/syft/event/monitor"
	"github.com/anchore/syft/syft/file"
	"github.com/anchore/syft/syft/pkg"
	cpeutils "github.com/anchore/syft/syft/pkg/cataloger/common/cpe"
)

// PackageFactory describes a package cataloger task and creates its cataloger.
type PackageFactory interface {
	Factory
	PackageCataloger(CatalogingFactoryConfig) pkg.Cataloger
}

type packageFactory struct {
	name             string
	tags             []string
	catalogerFactory func(CatalogingFactoryConfig) pkg.Cataloger
}

func newPackageTaskFactory(name string, catalogerFactory func(CatalogingFactoryConfig) pkg.Cataloger, tags ...string) packageFactory {
	return packageFactory{
		name:             name,
		tags:             slices.Clone(tags),
		catalogerFactory: catalogerFactory,
	}
}

func newSimplePackageTaskFactory(name string, catalogerFactory func() pkg.Cataloger, tags ...string) packageFactory {
	return newPackageTaskFactory(name, func(CatalogingFactoryConfig) pkg.Cataloger {
		return catalogerFactory()
	}, tags...)
}

func (f packageFactory) Name() string {
	return f.name
}

func (f packageFactory) Selectors() []string {
	return selectors(f.name, append(slices.Clone(f.tags), pkgcataloging.PackageTag)...)
}

// PackageCataloger returns the selectable (but not yet constructed) package cataloger for the given config.
func (f packageFactory) PackageCataloger(cfg CatalogingFactoryConfig) pkg.Cataloger {
	return builtinPackageCataloger(LazyPackageCataloger(f.name, func() pkg.Cataloger {
		return f.catalogerFactory(cfg)
	}), f.tags...)
}

func (f packageFactory) Task(cfg CatalogingFactoryConfig) Task {
	return NewPackageTask(cfg, f.PackageCataloger(cfg))
}

// NewPackageTask creates the scan Task for a package cataloger: progress reporting plus catalogPackages, with results
// added to the SBOM. The cataloger is not constructed until the task first runs, and is reused when the task runs
// again (e.g. once per nested archive).
func NewPackageTask(cfg CatalogingFactoryConfig, cataloger pkg.Cataloger) Task {
	name := cataloger.Name()
	cataloger = constructOnce(cataloger)

	fn := func(ctx context.Context, resolver file.Resolver, sbom sbomsync.Builder) error {
		log.WithFields("name", name).Trace("starting package cataloger")

		info := monitor.GenericTask{
			Title: monitor.Title{
				Default: prettyName(name),
			},
			ID:            name,
			ParentID:      monitor.PackageCatalogingTaskID,
			Context:       "",
			HideOnSuccess: true,
		}

		t := bus.StartCatalogerTask(ctx, info, -1, "")

		pkgs, relationships, err := catalogPackages(ctx, cfg, resolver, cataloger)

		sbom.AddPackages(pkgs...)
		sbom.AddRelationships(relationships...)
		t.Add(int64(len(pkgs)))

		t.SetCompleted()
		log.WithFields("name", name).Trace("package cataloger completed")

		return err
	}

	return NewTask(name, fn, packageCatalogerTags(cataloger)...)
}

// catalogPackages runs the package cataloger, then applies the post-processing every package cataloger gets during a
// scan (FoundBy, CPE generation, license content rules, file ownership, compliance, etc).
func catalogPackages(ctx context.Context, cfg CatalogingFactoryConfig, resolver file.Resolver, c pkg.Cataloger) ([]pkg.Package, []artifact.Relationship, error) {
	catalogerName := c.Name()
	pkgs, relationships, err := c.Catalog(ctx, resolver)

	log.WithFields("cataloger", catalogerName).Debugf("discovered %d packages", len(pkgs))

	pkgs, relationships = finalizePkgCatalogerResults(cfg, resolver, catalogerName, pkgs, relationships)

	pkgs, relationships = applyCompliance(cfg.ComplianceConfig, pkgs, relationships)

	return pkgs, relationships, err
}

func finalizePkgCatalogerResults(cfg CatalogingFactoryConfig, resolver file.PathResolver, catalogerName string, pkgs []pkg.Package, relationships []artifact.Relationship) ([]pkg.Package, []artifact.Relationship) {
	for i, p := range pkgs {
		if p.FoundBy == "" {
			p.FoundBy = catalogerName
		}

		if cfg.DataGenerationConfig.GenerateCPEs && !hasAuthoritativeCPE(p.CPEs) {
			// generate CPEs (note: this is excluded from package ID, so is safe to mutate)
			// we might have binary classified CPE already with the package so we want to append here
			dictionaryCPEs, ok := cpeutils.DictionaryFind(p)
			if ok {
				log.Tracef("used CPE dictionary to find CPEs for %s package %q: %s", p.Type, p.Name, dictionaryCPEs)
				p.CPEs = append(p.CPEs, dictionaryCPEs...)
			} else {
				p.CPEs = append(p.CPEs, cpeutils.Generate(p)...)
			}
		}

		// if we were not able to identify the language we have an opportunity
		// to try and get this value from the PURL. Worst case we assert that
		// we could not identify the language at either stage and set UnknownLanguage
		if p.Language == "" {
			p.Language = pkg.LanguageFromPURL(p.PURL)
		}

		if cfg.RelationshipsConfig.PackageFileOwnership {
			// create file-to-package relationships for files owned by the package
			owningRelationships, err := packageFileOwnershipRelationships(p, resolver)
			if err != nil {
				log.Debugf("unable to create any package-file relationships for package name=%q type=%q: %v", p.Name, p.Type, err)
			} else {
				relationships = append(relationships, owningRelationships...)
			}
		}

		// we want to know if the user wants to preserve license content or not in the final SBOM
		// note: this looks incorrect, but pkg.License.Content is NOT used to compute the Package ID
		// this does NOT change the reproducibility of the Package ID
		applyLicenseContentRules(&p, cfg.LicenseConfig)

		pkgs[i] = p
	}
	return pkgs, relationships
}

type packageReplacement struct {
	original artifact.ID
	pkg      pkg.Package
}

func applyCompliance(cfg cataloging.ComplianceConfig, pkgs []pkg.Package, relationships []artifact.Relationship) ([]pkg.Package, []artifact.Relationship) {
	remainingPkgs, droppedPkgs, replacements := filterNonCompliantPackages(pkgs, cfg)

	relIdx := relationship.NewIndex(relationships...)
	for _, p := range droppedPkgs {
		relIdx.Remove(p.ID())
	}

	for _, replacement := range replacements {
		relIdx.Replace(replacement.original, replacement.pkg)
	}

	return remainingPkgs, relIdx.All()
}

func filterNonCompliantPackages(pkgs []pkg.Package, cfg cataloging.ComplianceConfig) ([]pkg.Package, []pkg.Package, []packageReplacement) {
	var remainingPkgs, droppedPkgs []pkg.Package
	var replacements []packageReplacement
	for _, p := range pkgs {
		keep, replacement := applyComplianceRules(&p, cfg)
		if keep {
			remainingPkgs = append(remainingPkgs, p)
		} else {
			droppedPkgs = append(droppedPkgs, p)
		}
		if replacement != nil {
			replacements = append(replacements, *replacement)
		}
	}

	return remainingPkgs, droppedPkgs, replacements
}

func applyComplianceRules(p *pkg.Package, cfg cataloging.ComplianceConfig) (bool, *packageReplacement) {
	var drop bool
	var replacement *packageReplacement

	applyComplianceRule := func(value, fieldName string, action cataloging.ComplianceAction) bool {
		if strings.TrimSpace(value) != "" {
			return false
		}

		loc := "unknown"
		locs := p.Locations.ToSlice()
		if len(locs) > 0 {
			loc = locs[0].FullNestedPath()
		}
		switch action {
		case cataloging.ComplianceActionDrop:
			log.WithFields("pkg", p.String(), "location", loc).Debugf("package with missing %s, dropping", fieldName)
			drop = true

		case cataloging.ComplianceActionStub:
			log.WithFields("pkg", p.String(), "location", loc).Debugf("package with missing %s, stubbing with default value", fieldName)
			return true

		case cataloging.ComplianceActionKeep:
			log.WithFields("pkg", p.String(), "location", loc, "field", fieldName).Trace("package with missing field, taking no action")
		}
		return false
	}

	ogID := p.ID()

	if applyComplianceRule(p.Name, "name", cfg.MissingName) {
		p.Name = cataloging.UnknownStubValue
		p.SetID()
	}

	if applyComplianceRule(p.Version, "version", cfg.MissingVersion) {
		p.Version = cataloging.UnknownStubValue
		p.SetID()
	}

	newID := p.ID()
	if newID != ogID {
		replacement = &packageReplacement{
			original: ogID,
			pkg:      *p,
		}
	}

	return !drop, replacement
}

func hasAuthoritativeCPE(cpes []cpe.CPE) bool {
	for _, c := range cpes {
		if c.Source != cpe.GeneratedSource {
			return true
		}
	}
	return false
}

func prettyName(s string) string {
	if s == "" {
		return ""
	}

	// Convert first character to uppercase
	r := []rune(s)
	r[0] = unicode.ToUpper(r[0])

	return strings.ReplaceAll(string(r), "-", " ")
}

func packageFileOwnershipRelationships(p pkg.Package, resolver file.PathResolver) ([]artifact.Relationship, error) {
	fileOwner, ok := p.Metadata.(pkg.FileOwner)
	if !ok {
		return nil, nil
	}

	locations := map[artifact.ID]file.Location{}

	for _, ownedPath := range fileOwner.OwnedFiles() {
		pathRefs, err := resolver.FilesByPath(ownedPath)
		if err != nil {
			return nil, fmt.Errorf("unable to find path for path=%q: %w", ownedPath, err)
		}

		if len(pathRefs) == 0 {
			// ideally we want to warn users about missing files from a package, however, it is very common for
			// container image authors to delete files that are not needed in order to keep image sizes small. Adding
			// a warning here would be needlessly noisy (even for popular base images).
			continue
		}

		for _, ref := range pathRefs {
			// an archive looks a relative path up from its root, but an owned path may be relative to
			// anything (a python RECORD is relative to site-packages), so only an absolute one owns a file in one
			if archive.ContainerPath(ref.Coordinates) != "" && !path.IsAbs(ownedPath) {
				continue
			}
			if oldRef, ok := locations[ref.ID()]; ok {
				log.Debugf("found path duplicate of %s", oldRef.FullNestedPath())
			}
			locations[ref.ID()] = ref
		}
	}

	var relationships []artifact.Relationship
	for _, location := range locations {
		relationships = append(relationships, artifact.Relationship{
			From: p,
			To:   location.Coordinates,
			Type: artifact.ContainsRelationship,
		})
	}
	return relationships, nil
}

func applyLicenseContentRules(p *pkg.Package, cfg cataloging.LicenseConfig) {
	if p.Licenses.Empty() {
		return
	}

	licenses := p.Licenses.ToSlice()
	for i := range licenses {
		l := &licenses[i]
		switch cfg.IncludeContent {
		case cataloging.LicenseContentIncludeUnknown:
			// we have an SPDX expression, which means this is NOT an unknown license
			// remove the content, we are only including content for unknown licenses by default
			if l.SPDXExpression != "" {
				licenses[i].Contents = ""
			}
		case cataloging.LicenseContentIncludeAll:
			// always include the content
		default:
			// clear it all out
			licenses[i].Contents = ""
		}
	}

	p.Licenses = pkg.NewLicenseSet(licenses...)
}
