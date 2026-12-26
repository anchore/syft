package cyclonedxhelpers

import (
	"fmt"
	"testing"

	"github.com/CycloneDX/cyclonedx-go"
	"github.com/google/go-cmp/cmp"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	stfile "github.com/anchore/stereoscope/pkg/file"
	"github.com/anchore/syft/syft/artifact"
	"github.com/anchore/syft/syft/file"
	"github.com/anchore/syft/syft/format/internal/cyclonedxutil/helpers"
	"github.com/anchore/syft/syft/linux"
	"github.com/anchore/syft/syft/pkg"
	"github.com/anchore/syft/syft/sbom"
	"github.com/anchore/syft/syft/source"
)

func Test_formatCPE(t *testing.T) {
	tests := []struct {
		cpe      string
		expected string
	}{
		{
			cpe:      "cpe:2.3:o:amazon:amazon_linux:2",
			expected: "cpe:2.3:o:amazon:amazon_linux:2:*:*:*:*:*:*:*",
		},
		{
			cpe:      "cpe:/o:opensuse:leap:15.2",
			expected: "cpe:2.3:o:opensuse:leap:15.2:*:*:*:*:*:*:*",
		},
		{
			cpe:      "invalid-cpe",
			expected: "",
		},
	}

	for _, test := range tests {
		t.Run(test.cpe, func(t *testing.T) {
			out := formatCPE(test.cpe)
			assert.Equal(t, test.expected, out)
		})
	}
}

func Test_relationships(t *testing.T) {
	p1 := pkg.Package{
		Name: "p1",
	}

	p2 := pkg.Package{
		Name: "p2",
	}

	p3 := pkg.Package{
		Name: "p3",
	}

	p4 := pkg.Package{
		Name: "p4",
	}

	for _, p := range []*pkg.Package{&p1, &p2, &p3, &p4} {
		p.PURL = fmt.Sprintf("pkg:generic/%s@%s", p.Name, p.Name)
		p.SetID()
	}

	tests := []struct {
		name     string
		sbom     sbom.SBOM
		expected *[]cyclonedx.Dependency
	}{
		{
			name: "package dependencyOf relationships output as dependencies",
			sbom: sbom.SBOM{
				Artifacts: sbom.Artifacts{
					Packages: pkg.NewCollection(p1, p2, p3, p4),
				},
				Relationships: []artifact.Relationship{
					{
						From: p2,
						To:   p1,
						Type: artifact.DependencyOfRelationship,
					},
					{
						From: p3,
						To:   p1,
						Type: artifact.DependencyOfRelationship,
					},
					{
						From: p4,
						To:   p2,
						Type: artifact.DependencyOfRelationship,
					},
				},
			},
			expected: &[]cyclonedx.Dependency{
				{
					Ref: helpers.DeriveBomRef(p1),
					Dependencies: &[]string{
						helpers.DeriveBomRef(p2),
						helpers.DeriveBomRef(p3),
					},
				},
				{
					Ref: helpers.DeriveBomRef(p2),
					Dependencies: &[]string{
						helpers.DeriveBomRef(p4),
					},
				},
			},
		},
		{
			name: "package contains relationships not output",
			sbom: sbom.SBOM{
				Artifacts: sbom.Artifacts{
					Packages: pkg.NewCollection(p1, p2, p3),
				},
				Relationships: []artifact.Relationship{
					{
						From: p2,
						To:   p1,
						Type: artifact.ContainsRelationship,
					},
					{
						From: p3,
						To:   p1,
						Type: artifact.ContainsRelationship,
					},
				},
			},
			expected: nil,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			cdx := ToFormatModel(test.sbom)
			got := cdx.Dependencies
			require.Equal(t, test.expected, got)
		})
	}
}

func Test_FileComponents(t *testing.T) {
	p1 := pkg.Package{
		Name: "p1",
	}
	tests := []struct {
		name string
		sbom sbom.SBOM
		want []cyclonedx.Component
	}{
		{
			name: "sbom coordinates with file metadata are serialized to cdx along with packages",
			sbom: sbom.SBOM{
				Artifacts: sbom.Artifacts{
					Packages: pkg.NewCollection(p1),
					FileMetadata: map[file.Coordinates]file.Metadata{
						{RealPath: "/test"}: {Path: "/test", Type: stfile.TypeRegular},
					},
					FileDigests: map[file.Coordinates][]file.Digest{
						{RealPath: "/test"}: {
							{
								Algorithm: "sha256",
								Value:     "xyz12345",
							},
						},
					},
				},
			},
			want: []cyclonedx.Component{
				{
					BOMRef: "2a1fc74ade23e357",
					Type:   cyclonedx.ComponentTypeLibrary,
					Name:   "p1",
				},
				{
					BOMRef: "3f31cb2d98be6c1e",
					Name:   "/test",
					Type:   cyclonedx.ComponentTypeFile,
					Hashes: &[]cyclonedx.Hash{
						{Algorithm: "SHA-256", Value: "xyz12345"},
					},
				},
			},
		},
		{
			name: "sbom coordinates that don't contain metadata are not added to the final output",
			sbom: sbom.SBOM{
				Artifacts: sbom.Artifacts{
					FileMetadata: map[file.Coordinates]file.Metadata{
						{RealPath: "/test"}: {Path: "/test", Type: stfile.TypeRegular},
					},
					FileDigests: map[file.Coordinates][]file.Digest{
						{RealPath: "/test"}: {
							{
								Algorithm: "sha256",
								Value:     "xyz12345",
							},
						},
						{RealPath: "/test-2"}: {
							{
								Algorithm: "sha256",
								Value:     "xyz678910",
							},
						},
					},
				},
			},
			want: []cyclonedx.Component{
				{
					BOMRef: "3f31cb2d98be6c1e",
					Name:   "/test",
					Type:   cyclonedx.ComponentTypeFile,
					Hashes: &[]cyclonedx.Hash{
						{Algorithm: "SHA-256", Value: "xyz12345"},
					},
				},
			},
		},
		{
			name: "sbom coordinates that return hashes not covered by cdx only include valid digests",
			sbom: sbom.SBOM{
				Artifacts: sbom.Artifacts{
					FileMetadata: map[file.Coordinates]file.Metadata{
						{RealPath: "/test"}: {Path: "/test", Type: stfile.TypeRegular},
					},
					FileDigests: map[file.Coordinates][]file.Digest{
						{RealPath: "/test"}: {
							{
								Algorithm: "xxh64",
								Value:     "xyz12345",
							},
							{
								Algorithm: "sha256",
								Value:     "xyz678910",
							},
						},
					},
				},
			},
			want: []cyclonedx.Component{
				{
					BOMRef: "3f31cb2d98be6c1e",
					Name:   "/test",
					Type:   cyclonedx.ComponentTypeFile,
					Hashes: &[]cyclonedx.Hash{
						{Algorithm: "SHA-256", Value: "xyz678910"},
					},
				},
			},
		},
		{
			name: "sbom coordinates who's metadata is directory or symlink are skipped",
			sbom: sbom.SBOM{
				Artifacts: sbom.Artifacts{
					FileMetadata: map[file.Coordinates]file.Metadata{
						{RealPath: "/testdir"}: {
							Path: "/testdir",
							Type: stfile.TypeDirectory,
						},
						{RealPath: "/testsym"}: {
							Path: "/testsym",
							Type: stfile.TypeSymLink,
						},
						{RealPath: "/test"}: {Path: "/test", Type: stfile.TypeRegular},
					},
					FileDigests: map[file.Coordinates][]file.Digest{
						{RealPath: "/test"}: {
							{
								Algorithm: "sha256",
								Value:     "xyz12345",
							},
						},
					},
				},
			},
			want: []cyclonedx.Component{
				{
					BOMRef: "3f31cb2d98be6c1e",
					Name:   "/test",
					Type:   cyclonedx.ComponentTypeFile,
					Hashes: &[]cyclonedx.Hash{
						{Algorithm: "SHA-256", Value: "xyz12345"},
					},
				},
			},
		},
		{
			name: "executable metadata is encoded as properties on the file component",
			sbom: sbom.SBOM{
				Artifacts: sbom.Artifacts{
					FileMetadata: map[file.Coordinates]file.Metadata{
						{RealPath: "/bin/app"}: {Path: "/bin/app", Type: stfile.TypeRegular},
					},
					FileDigests: map[file.Coordinates][]file.Digest{
						{RealPath: "/bin/app"}: {{Algorithm: "sha256", Value: "xyz12345"}},
					},
					Executables: map[file.Coordinates]file.Executable{
						{RealPath: "/bin/app"}: {
							Format:            file.ELF,
							HasEntrypoint:     true,
							ImportedLibraries: []string{"libc.so.6", "libm.so.6"},
							ELFSecurityFeatures: &file.ELFSecurityFeatures{
								StackCanary:        new(true),
								NoExecutable:       true,
								RelocationReadOnly: file.RelocationReadOnlyFull,
							},
							Identifiers: []file.ExecutableIdentifier{
								{Kind: file.ELFGNUBuildID, Value: "0123456789abcdef0123456789abcdef01234567"},
								{Kind: file.GoBuildID, Value: "abc/def/ghi/jkl"},
							},
						},
					},
				},
			},
			want: []cyclonedx.Component{
				{
					BOMRef: string(file.Coordinates{RealPath: "/bin/app"}.ID()),
					Name:   "/bin/app",
					Type:   cyclonedx.ComponentTypeFile,
					Hashes: &[]cyclonedx.Hash{
						{Algorithm: "SHA-256", Value: "xyz12345"},
					},
					Properties: &[]cyclonedx.Property{
						{Name: "syft:file:executable:elfSecurityFeatures:dso", Value: "false"},
						{Name: "syft:file:executable:elfSecurityFeatures:nx", Value: "true"},
						{Name: "syft:file:executable:elfSecurityFeatures:pie", Value: "false"},
						{Name: "syft:file:executable:elfSecurityFeatures:relRO", Value: "full"},
						{Name: "syft:file:executable:elfSecurityFeatures:stackCanary", Value: "true"},
						{Name: "syft:file:executable:elfSecurityFeatures:symbolTableStripped", Value: "false"},
						{Name: "syft:file:executable:format", Value: "elf"},
						{Name: "syft:file:executable:hasEntrypoint", Value: "true"},
						{Name: "syft:file:executable:hasExports", Value: "false"},
						{Name: "syft:file:executable:identifiers:0:kind", Value: "elf-gnu-build-id"},
						{Name: "syft:file:executable:identifiers:0:value", Value: "0123456789abcdef0123456789abcdef01234567"},
						{Name: "syft:file:executable:identifiers:1:kind", Value: "go-build-id"},
						{Name: "syft:file:executable:identifiers:1:value", Value: "abc/def/ghi/jkl"},
						{Name: "syft:file:executable:importedLibraries:0", Value: "libc.so.6"},
						{Name: "syft:file:executable:importedLibraries:1", Value: "libm.so.6"},
					},
				},
			},
		},
		{
			name: "executables without file metadata are not added",
			sbom: sbom.SBOM{
				Artifacts: sbom.Artifacts{
					Packages: pkg.NewCollection(p1),
					Executables: map[file.Coordinates]file.Executable{
						{RealPath: "/bin/app"}: {
							Format:      file.ELF,
							Identifiers: []file.ExecutableIdentifier{{Kind: file.ELFGNUBuildID, Value: "0123456789abcdef"}},
						},
					},
				},
			},
			want: []cyclonedx.Component{
				{
					BOMRef: "2a1fc74ade23e357",
					Type:   cyclonedx.ComponentTypeLibrary,
					Name:   "p1",
				},
			},
		},
		{
			name: "sbom with no files serialized correctly",
			sbom: sbom.SBOM{
				Artifacts: sbom.Artifacts{
					Packages: pkg.NewCollection(p1),
				},
			},
			want: []cyclonedx.Component{
				{
					BOMRef: "2a1fc74ade23e357",
					Type:   cyclonedx.ComponentTypeLibrary,
					Name:   "p1",
				},
			},
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			cdx := ToFormatModel(test.sbom)
			got := *cdx.Components
			if diff := cmp.Diff(test.want, got); diff != "" {
				t.Errorf("cdx file components mismatch (-want +got):\n%s", diff)
			}
		})
	}
}

func Test_toBomDescriptor(t *testing.T) {
	type args struct {
		name        string
		version     string
		srcMetadata source.Description
	}
	tests := []struct {
		name string
		args args
		want *cyclonedx.Metadata
	}{
		{
			name: "with image labels source metadata",
			args: args{
				name:    "test-image",
				version: "1.0.0",
				srcMetadata: source.Description{
					Metadata: source.ImageMetadata{
						Labels: map[string]string{
							"key1": "value1",
						},
					},
				},
			},
			want: &cyclonedx.Metadata{
				Timestamp:  "",
				Lifecycles: nil,
				Tools: &cyclonedx.ToolsChoice{
					Components: &[]cyclonedx.Component{
						{
							Type:    cyclonedx.ComponentTypeApplication,
							Author:  "anchore",
							Name:    "test-image",
							Version: "1.0.0",
						},
					},
				},
				Authors: nil,
				Component: &cyclonedx.Component{
					BOMRef:             "",
					MIMEType:           "",
					Type:               "container",
					Supplier:           nil,
					Author:             "",
					Publisher:          "",
					Group:              "",
					Name:               "",
					Version:            "",
					Description:        "",
					Scope:              "",
					Hashes:             nil,
					Licenses:           nil,
					Copyright:          "",
					CPE:                "",
					PackageURL:         "",
					SWID:               nil,
					Modified:           nil,
					Pedigree:           nil,
					ExternalReferences: nil,
					Properties:         nil,
					Components:         nil,
					Evidence:           nil,
					ReleaseNotes:       nil,
				},
				Manufacture: nil,
				Supplier:    nil,
				Licenses:    nil,
				Properties: &[]cyclonedx.Property{
					{
						Name:  "syft:image:labels:key1",
						Value: "value1",
					},
				},
			},
		},
		{
			name: "with optional supplier is on the root component and bom metadata",
			args: args{
				name:    "test-image",
				version: "1.0.0",
				srcMetadata: source.Description{
					Name:     "test-image",
					Version:  "1.0.0",
					Supplier: "optional-supplier",
					Metadata: source.ImageMetadata{},
				},
			},
			want: &cyclonedx.Metadata{
				Timestamp:  "",
				Lifecycles: nil,
				Tools: &cyclonedx.ToolsChoice{
					Components: &[]cyclonedx.Component{
						{
							Type:    cyclonedx.ComponentTypeApplication,
							Author:  "anchore",
							Name:    "test-image",
							Version: "1.0.0",
						},
					},
				},
				Authors: nil,
				Component: &cyclonedx.Component{
					BOMRef:   "",
					MIMEType: "",
					Type:     "container",
					Supplier: &cyclonedx.OrganizationalEntity{
						Name: "optional-supplier",
					},
					Author:             "",
					Publisher:          "",
					Group:              "",
					Name:               "test-image",
					Version:            "1.0.0",
					Description:        "",
					Scope:              "",
					Hashes:             nil,
					Licenses:           nil,
					Copyright:          "",
					CPE:                "",
					PackageURL:         "",
					SWID:               nil,
					Modified:           nil,
					Pedigree:           nil,
					ExternalReferences: nil,
					Properties:         nil,
					Components:         nil,
					Evidence:           nil,
					ReleaseNotes:       nil,
				},
				Manufacture: nil,
				Supplier: &cyclonedx.OrganizationalEntity{
					Name: "optional-supplier",
				},
				Licenses: nil,
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			subject := toBomDescriptor(tt.args.name, tt.args.version, tt.args.srcMetadata)

			require.NotEmpty(t, subject.Component.BOMRef)
			subject.Timestamp = "" // not under test

			require.NotNil(t, subject.Component)
			require.NotEmpty(t, subject.Component.BOMRef)
			subject.Component.BOMRef = "" // not under test

			if d := cmp.Diff(tt.want, subject); d != "" {
				t.Errorf("toBomDescriptor() mismatch (-want +got):\n%s", d)
			}
		})
	}
}

func Test_toBomProperties(t *testing.T) {
	tests := []struct {
		name        string
		srcMetadata source.Description
		props       *[]cyclonedx.Property
	}{
		{
			name: "ImageMetadata without labels",
			srcMetadata: source.Description{
				Metadata: source.ImageMetadata{
					Labels: map[string]string{},
				},
			},
			props: nil,
		},
		{
			name: "ImageMetadata with labels",
			srcMetadata: source.Description{
				Metadata: source.ImageMetadata{
					Labels: map[string]string{
						"label1": "value1",
						"label2": "value2",
					},
				},
			},
			props: &[]cyclonedx.Property{
				{Name: "syft:image:labels:label1", Value: "value1"},
				{Name: "syft:image:labels:label2", Value: "value2"},
			},
		},
		{
			name: "not ImageMetadata",
			srcMetadata: source.Description{
				Metadata: source.FileMetadata{},
			},
			props: nil,
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			props := toBomProperties(test.srcMetadata)
			require.Equal(t, test.props, props)
		})
	}
}

func Test_toOsComponent(t *testing.T) {
	tests := []struct {
		name     string
		release  linux.Release
		expected cyclonedx.Component
	}{
		{
			name: "basic os component",
			release: linux.Release{
				ID:        "myLinux",
				VersionID: "myVersion",
			},
			expected: cyclonedx.Component{
				BOMRef:  "os:myLinux@myVersion",
				Type:    cyclonedx.ComponentTypeOS,
				Name:    "myLinux",
				Version: "myVersion",
				SWID: &cyclonedx.SWID{
					TagID:   "myLinux",
					Name:    "myLinux",
					Version: "myVersion",
				},
				Properties: &[]cyclonedx.Property{
					{
						Name:  "syft:distro:extendedSupport",
						Value: "false",
					},
					{
						Name:  "syft:distro:id",
						Value: "myLinux",
					},
					{
						Name:  "syft:distro:versionID",
						Value: "myVersion",
					},
				},
			},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			gotSlice := toOSComponent(&test.release)
			require.Len(t, gotSlice, 1)
			got := gotSlice[0]
			require.Equal(t, test.expected, got)
		})
	}
}

func Test_toOSBomRef(t *testing.T) {
	tests := []struct {
		name      string
		osName    string
		osVersion string
		expected  string
	}{
		{
			name:      "no name or version specified",
			osName:    "",
			osVersion: "",
			expected:  "os:unknown",
		},
		{
			name:      "no version specified",
			osName:    "my-name",
			osVersion: "",
			expected:  "os:my-name",
		},
		{
			name:      "no name specified",
			osName:    "",
			osVersion: "my-version",
			expected:  "os:unknown",
		},
		{
			name:      "both name and version specified",
			osName:    "my-name",
			osVersion: "my-version",
			expected:  "os:my-name@my-version",
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got := toOSBomRef(test.osName, test.osVersion)
			require.Equal(t, test.expected, got)
		})
	}
}

func Test_nestedArchiveFiles(t *testing.T) {
	top := file.NewCoordinates("/etc/os-release", "")
	inA := file.Coordinates{RealPath: "/app.war", FullPath: "/app.war!/WEB-INF/lib/a.jar!/META-INF/MANIFEST.MF"}
	inB := file.Coordinates{RealPath: "/app.war", FullPath: "/app.war!/WEB-INF/lib/b.jar!/odd:na%me.txt"}
	inWar := file.Coordinates{RealPath: "/app.war", FullPath: "/app.war!/index.html"}
	dir := file.Coordinates{RealPath: "/app.war", FullPath: "/app.war!/WEB-INF/lib/c.jar!/META-INF"}
	sha := []file.Digest{{Algorithm: "sha256", Value: "abc"}}
	s := sbom.SBOM{Artifacts: sbom.Artifacts{
		FileMetadata: map[file.Coordinates]file.Metadata{
			// a directory resolver's metadata path is the path on the host, not the one scanned
			top:   {Path: "/host/scan/etc/os-release"},
			inA:   {},
			inB:   {},
			inWar: {},
			dir:   {Type: stfile.TypeDirectory},
		},
		FileDigests: map[file.Coordinates][]file.Digest{inA: sha},
	}}

	bom := ToFormatModel(s)

	type node struct {
		Name     string
		Children []node
	}
	var tree func(cs *[]cyclonedx.Component) []node
	tree = func(cs *[]cyclonedx.Component) []node {
		if cs == nil {
			return nil
		}
		var out []node
		for _, c := range *cs {
			require.Equal(t, cyclonedx.ComponentTypeFile, c.Type)
			out = append(out, node{Name: c.Name, Children: tree(c.Components)})
		}
		return out
	}
	// each archive holding a file is a component, synthesized when not otherwise described; an archive
	// holding only skipped files is left out
	assert.Equal(t, []node{
		{Name: "/app.war", Children: []node{
			{Name: "/WEB-INF/lib/a.jar", Children: []node{{Name: "/META-INF/MANIFEST.MF"}}},
			{Name: "/WEB-INF/lib/b.jar", Children: []node{{Name: "/odd:na%me.txt"}}},
			{Name: "/index.html"},
		}},
		{Name: "/etc/os-release"},
	}, tree(bom.Components))

	decoded, err := helpers.ToSyftModel(bom)
	require.NoError(t, err)

	war := file.NewCoordinates("/app.war", "")
	a := file.Coordinates{RealPath: "/app.war", FullPath: "/app.war!/WEB-INF/lib/a.jar"}
	b := file.Coordinates{RealPath: "/app.war", FullPath: "/app.war!/WEB-INF/lib/b.jar"}
	var got []file.Coordinates
	for c := range decoded.Artifacts.FileMetadata {
		got = append(got, c)
	}
	assert.ElementsMatch(t, []file.Coordinates{top, war, a, b, inA, inB, inWar}, got)
	assert.Equal(t, map[file.Coordinates][]file.Digest{inA: sha}, decoded.Artifacts.FileDigests)
}
