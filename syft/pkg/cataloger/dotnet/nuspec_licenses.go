package dotnet

import (
	"bufio"
	"bytes"
	"context"
	"encoding/xml"
	"io"
	"path"
	"sort"
	"strings"

	"github.com/anchore/syft/internal"
	"github.com/anchore/syft/internal/log"
	"github.com/anchore/syft/syft/artifact"
	"github.com/anchore/syft/syft/file"
	"github.com/anchore/syft/syft/pkg"
	"github.com/anchore/syft/syft/pkg/cataloger/internal/licenses"
)

const (
	nuspecGlob        = "**/*.nuspec"
	nuspecGlobUpper   = "**/*.NUSPEC"
	maxNuspecFileSize = 1 << 20 // 1 MiB
)

var utf8BOM = []byte{0xEF, 0xBB, 0xBF}

type nuspecPackage struct {
	XMLName  xml.Name       `xml:"package"`
	Metadata nuspecMetadata `xml:"metadata"`
}

type nuspecMetadata struct {
	ID         string        `xml:"id"`
	Version    string        `xml:"version"`
	License    nuspecLicense `xml:"license"`
	LicenseURL string        `xml:"licenseUrl"`
}

type nuspecLicense struct {
	Type  string `xml:"type,attr"`
	Value string `xml:",chardata"`
}

type nuspecEntry struct {
	id       string
	version  string
	dir      string
	licenses []pkg.License
}

type nuspecLicenseIndex struct {
	byNameVersion map[string][]nuspecEntry
	byName        map[string][]nuspecEntry
}

func enrichPackagesWithNuspecLicenses(ctx context.Context, resolver file.Resolver, pkgs []pkg.Package, rels []artifact.Relationship) {
	if resolver == nil || len(pkgs) == 0 {
		return
	}

	idx := newNuspecLicenseIndex(ctx, resolver)
	if idx == nil {
		return
	}

	updatedByOldID := make(map[artifact.ID]pkg.Package)
	for i := range pkgs {
		p := &pkgs[i]
		if p.Type != pkg.DotnetPkg || !p.Licenses.Empty() {
			continue
		}

		lics := idx.licensesFor(*p)
		if len(lics) == 0 {
			continue
		}

		oldID := p.ID()
		p.Licenses = pkg.NewLicenseSet(lics...)
		p.SetID()
		if oldID != "" {
			updatedByOldID[oldID] = *p
		}
	}

	syncRelationshipPackages(rels, updatedByOldID)
}

func syncRelationshipPackages(rels []artifact.Relationship, updatedByOldID map[artifact.ID]pkg.Package) {
	if len(updatedByOldID) == 0 || len(rels) == 0 {
		return
	}

	for i := range rels {
		if fromPkg, ok := rels[i].From.(pkg.Package); ok {
			if updated, found := updatedByOldID[fromPkg.ID()]; found {
				rels[i].From = updated
			}
		}
		if toPkg, ok := rels[i].To.(pkg.Package); ok {
			if updated, found := updatedByOldID[toPkg.ID()]; found {
				rels[i].To = updated
			}
		}
	}
}

func newNuspecLicenseIndex(ctx context.Context, resolver file.Resolver) *nuspecLicenseIndex {
	locs, err := resolver.FilesByGlob(nuspecGlob, nuspecGlobUpper)
	if err != nil {
		log.WithFields("error", err).Trace("unable to search for .nuspec files")
		return nil
	}
	if len(locs) == 0 {
		return nil
	}

	locs = sortAndDeduplicateLocations(locs)
	idx := &nuspecLicenseIndex{
		byNameVersion: make(map[string][]nuspecEntry),
		byName:        make(map[string][]nuspecEntry),
	}

	for _, loc := range locs {
		entry, ok := readNuspecEntry(ctx, resolver, loc)
		if !ok {
			continue
		}
		nvKey := nuspecKey(entry.id, entry.version)
		idx.byNameVersion[nvKey] = append(idx.byNameVersion[nvKey], entry)
		nameKey := strings.ToLower(entry.id)
		idx.byName[nameKey] = append(idx.byName[nameKey], entry)
	}

	if len(idx.byName) == 0 {
		return nil
	}
	return idx
}

func sortAndDeduplicateLocations(locs []file.Location) []file.Location {
	sorted := make([]file.Location, len(locs))
	copy(sorted, locs)
	sort.Slice(sorted, func(i, j int) bool {
		return sorted[i].FullNestedPath() < sorted[j].FullNestedPath()
	})

	deduped := make([]file.Location, 0, len(sorted))
	seen := make(map[string]struct{}, len(sorted))
	for _, loc := range sorted {
		k := loc.FullNestedPath() + "\x00" + loc.AccessPath + "\x00" + loc.FileSystemID
		if _, ok := seen[k]; ok {
			continue
		}
		seen[k] = struct{}{}
		deduped = append(deduped, loc)
	}
	return deduped
}

func readNuspecEntry(ctx context.Context, resolver file.Resolver, loc file.Location) (nuspecEntry, bool) {
	reader, err := resolver.FileContentsByLocation(loc)
	if err != nil {
		log.WithFields("error", err, "path", loc.FullNestedPath()).Trace("unable to read .nuspec file")
		return nuspecEntry{}, false
	}
	defer internal.CloseAndLogError(reader, loc.FullNestedPath())

	meta, err := parseNuspec(reader)
	if err != nil {
		log.WithFields("error", err, "path", loc.FullNestedPath()).Trace("unable to parse .nuspec file")
		return nuspecEntry{}, false
	}
	if meta.ID == "" {
		return nuspecEntry{}, false
	}

	lics := extractNuspecLicenses(ctx, resolver, loc, *meta)
	if len(lics) == 0 {
		return nuspecEntry{}, false
	}

	return nuspecEntry{
		id:       meta.ID,
		version:  meta.Version,
		dir:      path.Dir(loc.LocalPath()),
		licenses: lics,
	}, true
}

func parseNuspec(r io.Reader) (*nuspecMetadata, error) {
	br := bufio.NewReader(io.LimitReader(r, maxNuspecFileSize))
	if prefix, err := br.Peek(len(utf8BOM)); err == nil && bytes.Equal(prefix, utf8BOM) {
		_, _ = br.Discard(len(utf8BOM))
	}

	var parsed nuspecPackage
	dec := xml.NewDecoder(br)
	if err := dec.Decode(&parsed); err != nil {
		return nil, err
	}

	meta := nuspecMetadata{
		ID:      strings.TrimSpace(parsed.Metadata.ID),
		Version: strings.TrimSpace(parsed.Metadata.Version),
		License: nuspecLicense{
			Type:  strings.TrimSpace(parsed.Metadata.License.Type),
			Value: strings.TrimSpace(parsed.Metadata.License.Value),
		},
		LicenseURL: strings.TrimSpace(parsed.Metadata.LicenseURL),
	}
	return &meta, nil
}

func extractNuspecLicenses(ctx context.Context, resolver file.Resolver, loc file.Location, meta nuspecMetadata) []pkg.License {
	licVal := strings.TrimSpace(meta.License.Value)
	licType := strings.ToLower(strings.TrimSpace(meta.License.Type))
	licURL := usableNuspecLicenseURL(meta.LicenseURL)

	if licVal != "" {
		if licType == "file" {
			if target, ok := resolveNuspecLicenseFilePath(loc, licVal); ok {
				if found := licenses.FindAtPaths(ctx, resolver, target); len(found) > 0 {
					return found
				}
			}
			return licenseFromURL(ctx, loc, licURL)
		}

		if licType == "" || licType == "expression" {
			lic := pkg.NewLicenseFromFieldsWithContext(ctx, licVal, licURL, &loc)
			if !lic.Empty() {
				return []pkg.License{lic}
			}
			return nil
		}
	}

	return licenseFromURL(ctx, loc, licURL)
}

func licenseFromURL(ctx context.Context, loc file.Location, licURL string) []pkg.License {
	if licURL == "" {
		return nil
	}
	lic := pkg.NewLicenseFromFieldsWithContext(ctx, "", licURL, &loc)
	if lic.Empty() {
		return nil
	}
	return []pkg.License{lic}
}

func resolveNuspecLicenseFilePath(loc file.Location, raw string) (string, bool) {
	clean, ok := cleanNuspecLicensePath(raw)
	if !ok {
		return "", false
	}
	baseDir := path.Dir(loc.LocalPath())
	if baseDir == "." || baseDir == "" {
		return clean, true
	}
	return path.Join(baseDir, clean), true
}

func cleanNuspecLicensePath(raw string) (string, bool) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", false
	}
	normalized := strings.ReplaceAll(trimmed, "\\", "/")
	if strings.HasPrefix(normalized, "/") || (len(normalized) >= 2 && normalized[1] == ':') {
		return "", false
	}
	clean := path.Clean(normalized)
	if clean == "." || clean == ".." || strings.HasPrefix(clean, "../") || strings.HasPrefix(clean, "/") {
		return "", false
	}
	return clean, true
}

func usableNuspecLicenseURL(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return ""
	}
	normalized := strings.TrimRight(strings.ToLower(trimmed), "/")
	if normalized == "https://aka.ms/deprecatelicenseurl" || normalized == "http://aka.ms/deprecatelicenseurl" {
		return ""
	}
	return trimmed
}

func (idx *nuspecLicenseIndex) licensesFor(p pkg.Package) []pkg.License {
	if p.Name == "" {
		return nil
	}

	if entries := idx.byNameVersion[nuspecKey(p.Name, p.Version)]; len(entries) > 0 {
		if matched := collectDirMatchingLicenses(p, entries); len(matched) > 0 {
			return matched
		}
		return collectAllEntryLicenses(entries)
	}

	if entries := idx.byName[strings.ToLower(p.Name)]; len(entries) > 0 {
		return collectDirMatchingLicenses(p, entries)
	}

	return nil
}

func collectDirMatchingLicenses(p pkg.Package, entries []nuspecEntry) []pkg.License {
	var out []pkg.License
	for _, e := range entries {
		if packageInDir(p, e.dir) {
			out = append(out, e.licenses...)
		}
	}
	return out
}

func collectAllEntryLicenses(entries []nuspecEntry) []pkg.License {
	var out []pkg.License
	for _, e := range entries {
		out = append(out, e.licenses...)
	}
	return out
}

func packageInDir(p pkg.Package, dir string) bool {
	for _, loc := range p.Locations.ToSlice() {
		if isWithinDir(loc.LocalPath(), dir) {
			return true
		}
	}
	return false
}

func isWithinDir(locPath, dir string) bool {
	locDir := path.Dir(locPath)
	if dir == "" || dir == "." || dir == "/" {
		return locDir == dir
	}
	return locDir == dir || strings.HasPrefix(locDir, dir+"/")
}

func nuspecKey(id, version string) string {
	return strings.ToLower(id) + "/" + strings.ToLower(version)
}
