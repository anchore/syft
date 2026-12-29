package python

import (
	"context"
	"fmt"
	"strings"

	"github.com/BurntSushi/toml"

	"github.com/anchore/syft/internal/log"
	"github.com/anchore/syft/internal/unknown"
	"github.com/anchore/syft/syft/artifact"
	"github.com/anchore/syft/syft/file"
	"github.com/anchore/syft/syft/pkg"
	"github.com/anchore/syft/syft/pkg/cataloger/generic"
)

// pylockFile is the part of a PEP 751 lock file (pylock.toml) that names the locked packages.
// See https://packaging.python.org/en/latest/specifications/pylock-toml/
type pylockFile struct {
	LockVersion string          `toml:"lock-version"`
	Packages    []pylockPackage `toml:"packages"`
}

type pylockPackage struct {
	Name    string `toml:"name"`
	Version string `toml:"version"`
}

type pylockParser struct {
	cfg             CatalogerConfig
	licenseResolver pythonLicenseResolver
}

func newPylockParser(cfg CatalogerConfig) pylockParser {
	return pylockParser{
		cfg:             cfg,
		licenseResolver: newPythonLicenseResolver(cfg),
	}
}

// parsePylock is a parser function for pylock.toml contents, returning all the packages discovered.
func (pp pylockParser) parsePylock(ctx context.Context, _ file.Resolver, _ *generic.Environment, reader file.LocationReadCloser) ([]pkg.Package, []artifact.Relationship, error) {
	var lock pylockFile
	if _, err := toml.NewDecoder(reader).Decode(&lock); err != nil {
		return nil, nil, fmt.Errorf("failed to parse pylock.toml file: %w", err)
	}

	// the specification asks tools to reject a lock-version with a major version they do not know
	if major, _, _ := strings.Cut(lock.LockVersion, "."); major != "1" {
		return nil, nil, fmt.Errorf("unsupported pylock.toml lock-version %q", lock.LockVersion)
	}

	var pkgs []pkg.Package
	for _, p := range lock.Packages {
		// the version is optional for a package from a directory or a VCS, the same as an unpinned requirement
		if p.Name == "" || p.Version == "" {
			log.WithFields("path", reader.FullNestedPath(), "name", p.Name, "version", p.Version).Trace("skipping pylock.toml package without a name or version")
			continue
		}
		pkgs = append(pkgs, newPackageForIndex(
			ctx,
			pp.licenseResolver,
			p.Name,
			p.Version,
			reader.WithAnnotation(pkg.EvidenceAnnotationKey, pkg.PrimaryEvidenceAnnotation),
		))
	}

	pkg.Sort(pkgs)

	return pkgs, nil, unknown.IfEmptyf(pkgs, "unable to determine packages")
}
