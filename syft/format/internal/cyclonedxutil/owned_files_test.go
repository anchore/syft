package cyclonedxutil

import (
	"bytes"
	"fmt"
	"testing"

	"github.com/CycloneDX/cyclonedx-go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/anchore/syft/internal/packagemetadata"
	"github.com/anchore/syft/internal/relationship"
	"github.com/anchore/syft/internal/sbomsync"
	"github.com/anchore/syft/syft/artifact"
	"github.com/anchore/syft/syft/file"
	"github.com/anchore/syft/syft/format/internal/cyclonedxutil/helpers"
	"github.com/anchore/syft/syft/pkg"
	"github.com/anchore/syft/syft/sbom"
)

func encodeOwnedFiles(t *testing.T, s sbom.SBOM, format cyclonedx.BOMFileFormat, ownedFiles string) *cyclonedx.BOM {
	t.Helper()
	enc, err := NewEncoder(DefaultVersion, format, false, ownedFiles)
	require.NoError(t, err)
	var buf bytes.Buffer
	require.NoError(t, enc.Encode(&buf, s))
	bom, err := NewDecoder(format).Decode(&buf)
	require.NoError(t, err)
	return bom
}

// listedFiles returns the files of each component, which are numbered from 0 without a gap.
func listedFiles(bom *cyclonedx.BOM) map[string][]string {
	files := map[string][]string{}
	for _, c := range *bom.Components {
		for _, p := range *c.Properties {
			if p.Name == fmt.Sprintf("syft:metadata:files:%d", len(files[c.Name])) {
				files[c.Name] = append(files[c.Name], p.Value)
			}
		}
	}
	return files
}

func TestEncoder_ownedFiles(t *testing.T) {
	const (
		idna = "/usr/lib/python3/site-packages/idna.egg-info"
		yaml = "/usr/lib/python3/site-packages/yaml.egg-info"
		link = "/lib/python3/site-packages/yaml.egg-info" // /lib is a symlink to /usr/lib
		doc  = "/usr/share/doc/python3-idna"
	)
	rpm := pkg.Package{Name: "python3-idna", Type: pkg.RpmPkg, Metadata: pkg.RpmDBEntry{Files: []pkg.RpmFileRecord{{Path: doc}, {Path: idna}}}}
	deb := pkg.Package{Name: "python3-yaml", Type: pkg.DebPkg, Metadata: pkg.DpkgDBEntry{Files: []pkg.DpkgFileRecord{{Path: link}}}}
	jvm := pkg.Package{Name: "openjdk", Type: pkg.BinaryPkg, Metadata: pkg.JavaVMInstallation{Files: []string{"/jvm/release", "", "/jvm/bin", "/jvm/bin"}}}
	ownedByRpm := pkg.Package{Name: "idna", Type: pkg.PythonPkg, Locations: file.NewLocationSet(file.NewLocation(idna))}
	ownedByDeb := pkg.Package{Name: "yaml", Type: pkg.PythonPkg, Locations: file.NewLocationSet(file.NewLocation(yaml))}
	for _, p := range []*pkg.Package{&rpm, &deb, &jvm, &ownedByRpm, &ownedByDeb} {
		p.SetID()
	}

	newSBOM := func(relationships ...artifact.Relationship) sbom.SBOM {
		return sbom.SBOM{Artifacts: sbom.Artifacts{Packages: pkg.NewCollection(rpm, deb, jvm, ownedByRpm, ownedByDeb)}, Relationships: relationships}
	}
	overlap := func(from, to pkg.Package, data any) artifact.Relationship {
		return artifact.Relationship{From: from, To: to, Type: artifact.OwnershipByFileOverlapRelationship, Data: data}
	}
	scanned := newSBOM()
	relationship.ByFileOwnershipOverlapWorker(nil, sbomsync.NewBuilder(&scanned).(sbomsync.Accessor))
	fromSyftJSON := newSBOM(
		overlap(rpm, ownedByRpm, map[string]any{"files": []any{idna}}),
		overlap(deb, ownedByDeb, map[string]any{"files": []any{yaml}}),
	)
	fromSPDX := newSBOM(overlap(rpm, ownedByRpm, nil))

	type byName = map[string][]string
	tests := []struct {
		name       string
		sbom       sbom.SBOM
		ownedFiles string
		wantFiles  byName // the files listed on each owner
		wantOwned  byName // the packages owned by each owner, once the document is read
	}{
		{
			name:       "none",
			sbom:       scanned,
			ownedFiles: NoOwnedFiles,
			wantFiles:  byName{},
			wantOwned:  byName{},
		},
		{
			name:       "overlapping",
			sbom:       scanned,
			ownedFiles: OverlappingOwnedFiles,
			wantFiles:  byName{"python3-idna": {idna}},
			wantOwned:  byName{"python3-idna": {"idna"}},
		},
		{
			name:      "default, with a file listed by way of a symlink",
			sbom:      fromSyftJSON,
			wantFiles: byName{"python3-idna": {idna}, "python3-yaml": {yaml}},
			wantOwned: byName{"python3-idna": {"idna"}, "python3-yaml": {"yaml"}},
		},
		{
			name:      "default, but the files are not known",
			sbom:      fromSPDX,
			wantFiles: byName{},
			wantOwned: byName{},
		},
		{
			name:       "all",
			sbom:       fromSyftJSON,
			ownedFiles: AllOwnedFiles,
			wantFiles:  byName{"python3-idna": {idna, doc}, "python3-yaml": {link, yaml}, "openjdk": {"/jvm/bin", "/jvm/release"}},
			wantOwned:  byName{"python3-idna": {"idna"}, "python3-yaml": {"yaml"}},
		},
	}
	formats := map[string]cyclonedx.BOMFileFormat{"json": cyclonedx.BOMFileFormatJSON, "xml": cyclonedx.BOMFileFormatXML}
	for _, tt := range tests {
		for formatName, format := range formats {
			t.Run(tt.name+"/"+formatName, func(t *testing.T) {
				s := tt.sbom
				for range 2 { // the second time from the document that was just written
					bom := encodeOwnedFiles(t, s, format, tt.ownedFiles)
					assert.Equal(t, tt.wantFiles, listedFiles(bom))

					decoded, err := helpers.ToSyftModel(bom)
					require.NoError(t, err)
					owned := byName{}
					for _, r := range decoded.Relationships {
						assert.Equal(t, artifact.OwnershipByFileOverlapRelationship, r.Type)
						owner := r.From.(pkg.Package).Name
						owned[owner] = append(owned[owner], r.To.(pkg.Package).Name)
					}
					assert.Equal(t, tt.wantOwned, owned)
					s = *decoded
				}
			})
		}
	}
}

func TestEncoder_ownedFiles_allMetadataTypes(t *testing.T) {
	for _, metadata := range packagemetadata.AllTypes() {
		name := packagemetadata.JSONName(metadata)
		t.Run(name, func(t *testing.T) {
			bom := cyclonedx.NewBOM()
			bom.Components = &[]cyclonedx.Component{{Type: cyclonedx.ComponentTypeLibrary, Name: "some", Properties: &[]cyclonedx.Property{
				{Name: "syft:package:metadataType", Value: name},
				{Name: "syft:metadata:files:0", Value: "/a"},
				{Name: "syft:metadata:files:1", Value: "/b"},
			}}}
			s, err := helpers.ToSyftModel(bom)
			require.NoError(t, err)

			want := map[string][]string{}
			if _, ok := metadata.(pkg.FileOwner); ok {
				want["some"] = []string{"/a", "/b"}
			}
			assert.Equal(t, want, listedFiles(encodeOwnedFiles(t, *s, cyclonedx.BOMFileFormatJSON, AllOwnedFiles)))
			assert.Empty(t, listedFiles(encodeOwnedFiles(t, *s, cyclonedx.BOMFileFormatJSON, OverlappingOwnedFiles)))
		})
	}
}
