package format

import (
	"strings"
	"testing"

	"github.com/CycloneDX/cyclonedx-go"
	"github.com/scylladb/go-set/strset"
	"github.com/spdx/tools-golang/spdx"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/anchore/syft/internal"
	"github.com/anchore/syft/syft/file"
	"github.com/anchore/syft/syft/format/common/cyclonedxhelpers"
	"github.com/anchore/syft/syft/format/common/spdxhelpers"
	"github.com/anchore/syft/syft/format/cyclonedxjson"
	"github.com/anchore/syft/syft/format/cyclonedxxml"
	"github.com/anchore/syft/syft/format/internal/cyclonedxutil"
	"github.com/anchore/syft/syft/format/internal/spdxutil"
	"github.com/anchore/syft/syft/format/spdxjson"
	"github.com/anchore/syft/syft/format/spdxtagvalue"
	"github.com/anchore/syft/syft/format/syftjson"
	"github.com/anchore/syft/syft/format/template"
	"github.com/anchore/syft/syft/pkg"
	"github.com/anchore/syft/syft/sbom"
	"github.com/anchore/syft/syft/source"
)

func Test_Encoders(t *testing.T) {
	// this is an explicit test that the default encoders and encoders are the same and does not error
	encs, err := DefaultEncodersConfig().Encoders()
	require.NoError(t, err)
	assert.NotEmpty(t, encs)

	expected := expectedDefaultEncoders()
	assertHasEncoders(t, expected, encs)
	assertHasEncoders(t, expected, Encoders())
}

func expectedDefaultEncoders() *strset.Set {
	expected := strset.New()
	// note: template is not expected in the default encoders
	expected.Add("syft-json@" + internal.JSONSchemaVersion) // TODO: support multiple versions
	expected.Add("syft-table@")                             // no version
	expected.Add("syft-text@")                              // no version
	expected.Add("github-json@")                            // no version
	expected.Add("purls@")                                  // no version
	for _, v := range spdxjson.SupportedVersions() {
		expected.Add("spdx-json@" + v)
	}
	for _, v := range spdxtagvalue.SupportedVersions() {
		expected.Add("spdx-tag-value@" + v)
	}
	for _, v := range cyclonedxjson.SupportedVersions() {
		expected.Add("cyclonedx-json@" + v)
	}
	for _, v := range cyclonedxxml.SupportedVersions() {
		expected.Add("cyclonedx-xml@" + v)
	}
	return expected
}

func assertHasEncoders(t *testing.T, expected *strset.Set, encs []sbom.FormatEncoder) {
	for _, enc := range encs {
		assert.True(t, expected.Has(string(enc.ID())+"@"+enc.Version()), "missing: "+string(enc.ID())+"@"+enc.Version())
	}

	if t.Failed() {
		t.Log("got encoders:")
		for _, enc := range encs {
			t.Log(" - " + string(enc.ID()) + "@" + enc.Version())
		}
	}
}

func TestEncodersConfig_Encoders(t *testing.T) {

	tests := []struct {
		name    string
		cfg     EncodersConfig
		want    *strset.Set
		wantErr require.ErrorAssertionFunc
	}{
		{
			name: "default",
			cfg:  DefaultEncodersConfig(),
			want: expectedDefaultEncoders(),
		},
		{
			name: "with template",
			cfg: func() EncodersConfig {
				cfg := DefaultEncodersConfig()
				cfg.Template.TemplatePath = "foo"
				return cfg
			}(),
			want: func() *strset.Set {
				expected := expectedDefaultEncoders()
				expected.Add("template@")
				return expected
			}(),
		},
		{
			name: "explicit versions template",
			cfg: EncodersConfig{
				Template:      template.DefaultEncoderConfig(),
				SyftJSON:      syftjson.DefaultEncoderConfig(),
				SPDXJSON:      spdxjson.DefaultEncoderConfig(),
				SPDXTagValue:  spdxtagvalue.DefaultEncoderConfig(),
				CyclonedxJSON: cyclonedxjson.DefaultEncoderConfig(),
				CyclonedxXML:  cyclonedxxml.DefaultEncoderConfig(),
			},
			want: func() *strset.Set {
				expected := strset.New()
				// note: template is not expected in the default encoders
				expected.Add("syft-json@" + internal.JSONSchemaVersion) // TODO: support multiple versions
				expected.Add("syft-table@")                             // no version
				expected.Add("syft-text@")                              // no version
				expected.Add("github-json@")                            // no version
				expected.Add("purls@")                                  // no version
				expected.Add("spdx-json@" + spdxutil.DefaultVersion)
				expected.Add("spdx-tag-value@" + spdxutil.DefaultVersion)
				expected.Add("cyclonedx-json@" + cyclonedxutil.DefaultVersion)
				expected.Add("cyclonedx-xml@" + cyclonedxutil.DefaultVersion)

				return expected
			}(),
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if tt.wantErr == nil {
				tt.wantErr = require.NoError
			}

			got, err := tt.cfg.Encoders()
			tt.wantErr(t, err)
			if err != nil {
				return
			}

			assertHasEncoders(t, tt.want, got)
		})
	}
}

// Issue #5597: model checksums identify the weight file, even when the
// cataloger also used a config file or only downloaded a header.
func TestModelWeightChecksums(t *testing.T) {
	weights := strings.Repeat("ab", 32)
	other := strings.Repeat("cd", 32)
	primary := func(path, layer string) file.Location {
		return file.NewLocationFromCoordinates(file.NewCoordinates(path, layer)).
			WithAnnotation(pkg.EvidenceAnnotationKey, pkg.PrimaryEvidenceAnnotation)
	}
	gguf := primary("/model.gguf", "")
	safe := primary("/model.safetensors", "")
	config := file.NewLocation("/config.json").WithAnnotation(pkg.EvidenceAnnotationKey, pkg.SupportingEvidenceAnnotation)
	layer := primary("/", "sha256:"+weights)
	blob := primary("/", "sha256:"+other)
	shard := primary("/model-00001-of-00002.safetensors", "")
	conflict := primary("/conflict.gguf", "")
	fromFile := source.FileMetadata{Path: "my/from-source.gguf", Digests: []file.Digest{{Algorithm: "sha256", Value: weights}}}
	fromArchive := fromFile
	fromArchive.MIMEType = "application/zip"
	direct := primary("/from-source.gguf", "")
	nested := direct
	nested.FullPath = "/from-source.gguf!/from-source.gguf"
	oci := source.OCIModelMetadata{
		ManifestDigest: blob.FileSystemID,
		Layers: []source.LayerMetadata{
			{MediaType: "application/vnd.docker.ai.model.file", Digest: blob.FileSystemID},
			{MediaType: "application/vnd.docker.ai.safetensors", Digest: layer.FileSystemID},
		},
	}
	ggufOCI := source.OCIModelMetadata{Layers: []source.LayerMetadata{
		{MediaType: "application/vnd.docker.ai.gguf.v3", Digest: layer.FileSystemID},
	}}
	multi := source.OCIModelMetadata{Layers: []source.LayerMetadata{
		{MediaType: "application/vnd.docker.ai.safetensors", Digest: layer.FileSystemID},
		{MediaType: "application/vnd.docker.ai.safetensors", Digest: blob.FileSystemID},
	}}
	incompleteOCI := source.OCIModelMetadata{Layers: []source.LayerMetadata{
		{MediaType: "application/vnd.docker.ai.safetensors"},
		{MediaType: "application/vnd.docker.ai.safetensors", Digest: layer.FileSystemID},
	}}
	for _, tc := range []struct {
		name      string
		metadata  any
		locations []file.Location
		source    any
		want      bool
	}{
		{"GGUF file", pkg.GGUFFileHeader{}, []file.Location{gguf}, nil, true},
		{"file source only", pkg.GGUFFileHeader{}, []file.Location{direct}, fromFile, true},
		{"no archive checksum on same-name member", pkg.GGUFFileHeader{}, []file.Location{direct}, fromArchive, false},
		{"no archive checksum on nested model", pkg.GGUFFileHeader{}, []file.Location{nested}, fromFile, false},
		{"conflicting SHA256 digests", pkg.GGUFFileHeader{}, []file.Location{conflict}, nil, false},
		{"only one shard found", pkg.SafeTensorsModelInfo{ShardCount: 1}, []file.Location{shard}, nil, false},
		{"SafeTensors with supporting config", pkg.SafeTensorsModelInfo{ShardCount: 1}, []file.Location{safe, config}, nil, true},
		{"no weight digest", pkg.SafeTensorsModelInfo{}, []file.Location{primary("/other.safetensors", ""), config}, nil, false},
		{"multiple weight files", pkg.SafeTensorsModelInfo{ShardCount: 2}, []file.Location{safe, primary("/other.safetensors", "")}, nil, false},
		{"merged GGUF with only one location", pkg.GGUFFileHeader{Parts: []pkg.GGUFFileHeader{{}}}, []file.Location{gguf}, nil, false},
		{"OCI weight layer and config", pkg.SafeTensorsModelInfo{ShardCount: 1}, []file.Location{blob, layer}, oci, true},
		{"OCI GGUF weight layer", pkg.GGUFFileHeader{}, []file.Location{layer}, &ggufOCI, true},
		{"OCI missing shard", pkg.SafeTensorsModelInfo{ShardCount: 1}, []file.Location{layer}, multi, false},
		{"OCI layer missing a digest", pkg.SafeTensorsModelInfo{ShardCount: 1}, []file.Location{layer}, incompleteOCI, false},
		{"OCI config only", pkg.SafeTensorsModelInfo{}, []file.Location{blob}, oci, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			model := pkg.Package{Name: "model", Type: pkg.ModelPkg, Metadata: tc.metadata, Locations: file.NewLocationSet(tc.locations...)}
			s := sbom.SBOM{
				Source: source.Description{Name: "source", Metadata: tc.source},
				Artifacts: sbom.Artifacts{
					Packages: pkg.NewCollection(model),
					FileDigests: map[file.Coordinates][]file.Digest{
						shard.Coordinates:    {{Algorithm: "sha256", Value: weights}},
						conflict.Coordinates: {{Algorithm: "sha256", Value: weights}, {Algorithm: "sha256", Value: other}},
						gguf.Coordinates:     {{Algorithm: "sha1", Value: strings.Repeat("ef", 20)}, {Algorithm: "sha256", Value: weights}},
						safe.Coordinates:     {{Algorithm: "sha256", Value: weights}},
						config.Coordinates:   {{Algorithm: "sha256", Value: other}},
						layer.Coordinates:    {{Algorithm: "sha256", Value: other}}, // fetched header only
						blob.Coordinates:     {{Algorithm: "sha256", Value: other}},
					},
				},
			}
			component := (*cyclonedxhelpers.ToFormatModel(s).Components)[0]
			p := spdxhelpers.ToFormatModel(s).Packages[0]
			require.Equal(t, model.Name, component.Name)
			require.Equal(t, model.Name, p.PackageName)
			assert.False(t, p.FilesAnalyzed)
			if tc.want {
				assert.Equal(t, &[]cyclonedx.Hash{{Algorithm: cyclonedx.HashAlgoSHA256, Value: weights}}, component.Hashes)
				assert.Equal(t, []spdx.Checksum{{Algorithm: spdx.SHA256, Value: weights}}, p.PackageChecksums)
			} else {
				assert.Nil(t, component.Hashes)
				assert.Empty(t, p.PackageChecksums)
			}
		})
	}
}

func TestModelWeightChecksumsIgnoreEmbeddedSBOMDigest(t *testing.T) {
	document := file.NewLocation("/model.syft.json").WithAnnotation(pkg.EvidenceAnnotationKey, pkg.PrimaryEvidenceAnnotation)
	model := pkg.Package{
		Name:      "model",
		Type:      pkg.ModelPkg,
		FoundBy:   "sbom-cataloger",
		Metadata:  pkg.GGUFFileHeader{},
		Locations: file.NewLocationSet(document),
	}
	s := sbom.SBOM{Artifacts: sbom.Artifacts{
		Packages: pkg.NewCollection(model),
		FileDigests: map[file.Coordinates][]file.Digest{
			document.Coordinates: {{Algorithm: "sha256", Value: strings.Repeat("ab", 32)}},
		},
	}}
	component := (*cyclonedxhelpers.ToFormatModel(s).Components)[0]
	p := spdxhelpers.ToFormatModel(s).Packages[0]
	require.Equal(t, model.Name, component.Name)
	require.Equal(t, model.Name, p.PackageName)
	assert.Nil(t, component.Hashes)
	assert.Empty(t, p.PackageChecksums)
}
