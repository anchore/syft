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

var _ generic.Parser = parseStackYaml

type stackYaml struct {
	ExtraDeps []extraDep `yaml:"extra-deps"`
}

type extraDepLocation struct {
	Git     string `yaml:"git"`
	GitHub  string `yaml:"github"`
	Archive string `yaml:"archive"`
	Hackage string `yaml:"hackage"`
	Commit  string `yaml:"commit"`
	Subdir  string `yaml:"subdir"`
}

type extraDep struct {
	encoding string
	location extraDepLocation
	isMap    bool
	skip     bool
}

func (d *extraDep) UnmarshalYAML(value *yaml.Node) error {
	switch value.Kind {
	case yaml.ScalarNode:
		return value.Decode(&d.encoding)
	case yaml.MappingNode:
		d.isMap = true
		return value.Decode(&d.location)
	default:
		d.skip = true
		return nil
	}
}

func baseName(path string) string {
	path = strings.TrimSuffix(path, "/")
	if idx := strings.LastIndex(path, "/"); idx != -1 {
		return path[idx+1:]
	}
	return path
}

func gitPackageName(location extraDepLocation) string {
	if location.Subdir != "" {
		return baseName(location.Subdir)
	}
	repo := location.Git
	if repo == "" {
		repo = location.GitHub
	}
	repo = strings.TrimSuffix(repo, "/")
	repo = strings.TrimSuffix(repo, ".git")
	return baseName(repo)
}

// parseStackYaml is a parser function for stack.yaml contents, returning all packages discovered.
func parseStackYaml(_ context.Context, _ file.Resolver, _ *generic.Environment, reader file.LocationReadCloser) ([]pkg.Package, []artifact.Relationship, error) {
	var stackFile stackYaml

	if err := yaml.NewDecoder(reader).Decode(&stackFile); err != nil {
		log.WithFields("error", err, "path", reader.FullNestedPath()).Trace("failed to parse stack.yaml")
		return nil, nil, fmt.Errorf("failed to parse stack.yaml file: %w", err)
	}

	var pkgs []pkg.Package
	for _, dep := range stackFile.ExtraDeps {
		if dep.skip {
			continue
		}
		if !dep.isMap {
			pkgName, pkgVersion, pkgHash := parseStackPackageEncoding(dep.encoding)
			pkgs = append(
				pkgs,
				newPackage(
					pkgName,
					pkgVersion,
					pkg.HackageStackYamlEntry{
						PkgHash: pkgHash,
					},
					reader.Location,
				),
			)
			continue
		}
		loc := dep.location
		switch {
		case loc.Hackage != "":
			pkgName, pkgVersion, pkgHash := parseStackPackageEncoding(loc.Hackage)
			pkgs = append(
				pkgs,
				newPackage(
					pkgName,
					pkgVersion,
					pkg.HackageStackYamlEntry{
						PkgHash: pkgHash,
					},
					reader.Location,
				),
			)
		case loc.Git != "" || loc.GitHub != "":
			pkgName := gitPackageName(loc)
			if pkgName == "" {
				continue
			}
			pkgs = append(
				pkgs,
				newPackage(
					pkgName,
					loc.Commit,
					pkg.HackageStackYamlEntry{},
					reader.Location,
				),
			)
		default:
			continue
		}
	}

	return pkgs, nil, unknown.IfEmptyf(pkgs, "unable to determine packages")
}
