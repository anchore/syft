package dotnet

import (
	"encoding/json"
	"path"
	"strings"

	"github.com/anchore/packageurl-go"
	"github.com/anchore/syft/internal"
	"github.com/anchore/syft/syft/file"
	"github.com/anchore/syft/syft/pkg"
)

// libmanJSON represents the libman.json file format in ASP.NET projects for describing javascript assets to be downloaded and bundled
// see https://github.com/aspnet/LibraryManager/wiki/libman.json-reference
type libmanJSON struct {
	Location        file.Location `json:"-"`
	Version         string        `json:"version"`
	DefaultProvider string        `json:"defaultProvider"`
	Libraries       []struct {
		Library     string   `json:"library"`
		Files       []string `json:"files"`
		Destination string   `json:"destination"`
		Provider    string   `json:"provider,omitempty"`
	} `json:"libraries"`
}

func (l *libmanJSON) packages() []pkg.Package {
	if l == nil {
		return nil
	}

	var pkgs []pkg.Package
	for _, lib := range l.Libraries {
		if lib.Provider == "filesystem" {
			// there is no name and version with filesystem providers
			continue
		}
		name, version, ok := splitLibmanLibrary(lib.Library)
		if !ok {
			continue
		}

		p := pkg.Package{
			Name:      name,
			Version:   version,
			Locations: file.NewLocationSet(l.Location),
			Type:      pkg.NpmPkg,
			PURL:      libmanPackageURL(name, version),
			Language:  pkg.JavaScript,
		}

		p.SetID()
		pkgs = append(pkgs, p)
	}

	return pkgs
}

// splitLibmanLibrary splits a libman library ID into a name and a version. The separator is the
// last "@" that is not the first character, so a scoped npm name such as "@popperjs/core@2.11.8"
// keeps its scope. A library ID with no version pinned (e.g. "@aspnet/signalr") is reported as
// not-ok, matching the existing handling of unversioned IDs.
func splitLibmanLibrary(library string) (name, version string, ok bool) {
	if library == "" {
		return "", "", false
	}

	// search past a leading "@" so that a scope is not mistaken for the version separator
	idx := strings.LastIndex(library[1:], "@")
	if idx < 0 {
		return "", "", false
	}
	idx++

	name = library[:idx]
	version = library[idx+1:]

	if name == "" || version == "" {
		return "", "", false
	}

	return name, version, true
}

// libmanPackageURL builds the npm PURL for a library, carrying a scope in the namespace so that
// "@popperjs/core" yields pkg:npm/%40popperjs/core (see https://github.com/package-url/purl-spec).
func libmanPackageURL(name, version string) string {
	var namespace string

	if fields := strings.SplitN(name, "/", 2); len(fields) > 1 {
		namespace = fields[0]
		name = fields[1]
	}

	return packageurl.NewPackageURL(
		packageurl.TypeNPM,
		namespace,
		name,
		version,
		nil,
		"",
	).ToString()
}

func newLibmanJSON(reader file.LocationReadCloser) (*libmanJSON, error) {
	var doc libmanJSON
	dec := json.NewDecoder(reader)
	if err := dec.Decode(&doc); err != nil {
		return nil, err
	}

	for i := range doc.Libraries {
		l := &doc.Libraries[i]
		if l.Provider == "" {
			l.Provider = doc.DefaultProvider
		}
	}

	doc.Location = reader.Location

	return &doc, nil
}

func findLibmanJSON(resolver file.Resolver, depsJSON file.Location) (*libmanJSON, error) {
	parent := path.Dir(depsJSON.LocalPath())
	loc := resolver.RelativeFileByPath(depsJSON, path.Join(parent, "libman.json"))
	if loc == nil {
		return nil, nil
	}

	reader, err := resolver.FileContentsByLocation(*loc)
	defer internal.CloseAndLogError(reader, loc.FullNestedPath())
	if err != nil {
		return nil, err
	}

	lj, err := newLibmanJSON(file.NewLocationReadCloser(*loc, reader))
	if err != nil {
		return nil, err
	}

	return lj, nil
}
