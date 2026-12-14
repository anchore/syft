package haskell

import (
	"context"
	"fmt"
	"strings"

	"go.yaml.in/yaml/v3"

	"github.com/anchore/syft/internal/log"
	"github.com/anchore/syft/internal/unknown"
	"github.com/anchore/syft/syft/artifact"
	"github.com/anchore/syft/syft/file"
	"github.com/anchore/syft/syft/pkg"
	"github.com/anchore/syft/syft/pkg/cataloger/generic"
)

var _ generic.Parser = parseStackLock

type stackLock struct {
	Packages  []stackPackage  `yaml:"packages"`
	Snapshots []stackSnapshot `yaml:"snapshots"`
}

type stackPackage struct {
	Completed completedPackage `yaml:"completed"`
}

type completedPackage struct {
	Hackage    string     `yaml:"hackage"`
	Name       string     `yaml:"name"`
	Version    string     `yaml:"version"`
	Git        string     `yaml:"git"`
	Archive    string     `yaml:"archive"`
	Sha256     string     `yaml:"sha256"`
	PantryTree pantryTree `yaml:"pantry-tree"`
}

type pantryTree struct {
	Size   int    `yaml:"size"`
	Sha256 string `yaml:"sha256"`
}

type stackSnapshot struct {
	Completed completedSnapshot `yaml:"completed"`
}

type completedSnapshot struct {
	URL string `yaml:"url"`
	Sha string `yaml:"sha256"`
}

// parseStackLock is a parser function for stack.yaml.lock contents, returning all packages discovered.
func parseStackLock(_ context.Context, _ file.Resolver, _ *generic.Environment, reader file.LocationReadCloser) ([]pkg.Package, []artifact.Relationship, error) {
	var lockFile stackLock

	if err := yaml.NewDecoder(reader).Decode(&lockFile); err != nil {
		log.WithFields("error", err, "path", reader.FullNestedPath()).Trace("failed to parse stack.yaml.lock")
		return nil, nil, fmt.Errorf("failed to parse stack.yaml.lock file: %w", err)
	}

	var (
		pkgs        []pkg.Package
		snapshotURL string
	)

	for _, snap := range lockFile.Snapshots {
		// TODO: handle multiple snapshots (split the metadata struct into more distinct structs and types)
		snapshotURL = snap.Completed.URL
	}

	for _, pack := range lockFile.Packages {
		completed := pack.Completed
		switch {
		case completed.Hackage != "":
			pkgName, pkgVersion, pkgHash := parseStackPackageEncoding(completed.Hackage)
			pkgs = append(
				pkgs,
				newPackage(
					pkgName,
					pkgVersion,
					pkg.HackageStackYamlLockEntry{
						PkgHash:     pkgHash,
						SnapshotURL: snapshotURL,
					},
					reader.Location,
				),
			)
		case completed.Git != "" && completed.Name != "":
			pkgs = append(
				pkgs,
				newPackage(
					completed.Name,
					completed.Version,
					pkg.HackageStackYamlLockEntry{
						PkgHash:     completed.PantryTree.Sha256,
						SnapshotURL: snapshotURL,
					},
					reader.Location,
				),
			)
		case completed.Archive != "" && completed.Name != "":
			pkgs = append(
				pkgs,
				newPackage(
					completed.Name,
					completed.Version,
					pkg.HackageStackYamlLockEntry{
						PkgHash:     completed.Sha256,
						SnapshotURL: snapshotURL,
					},
					reader.Location,
				),
			)
		}
	}

	return pkgs, nil, unknown.IfEmptyf(pkgs, "unable to determine packages")
}

func parseStackPackageEncoding(pkgEncoding string) (name, version, hash string) {
	lastDashIdx := strings.LastIndex(pkgEncoding, "-")
	if lastDashIdx == -1 {
		name = pkgEncoding
		return
	}
	name = pkgEncoding[:lastDashIdx]
	remainingEncoding := pkgEncoding[lastDashIdx+1:]
	encodingSplits := strings.Split(remainingEncoding, "@")
	version = encodingSplits[0]
	if len(encodingSplits) > 1 {
		// a pin is either "@sha256:<hash>,<size>" or "@rev:<n>", and only the first carries a
		// hash. without the comma the end index is -1 and the slice below goes out of range.
		colonIdx, commaIdx := strings.Index(encodingSplits[1], ":"), strings.Index(encodingSplits[1], ",")
		if colonIdx != -1 && commaIdx > colonIdx {
			hash = encodingSplits[1][colonIdx+1 : commaIdx]
		}
	}
	return
}
