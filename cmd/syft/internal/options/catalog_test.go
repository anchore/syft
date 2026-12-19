package options

import (
	"fmt"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/anchore/syft/internal/task"
)

func TestCatalog_PostLoad(t *testing.T) {
	tests := []struct {
		name    string
		options Catalog
		assert  func(t *testing.T, options Catalog)
		wantErr assert.ErrorAssertionFunc
	}{
		{
			name: "must have package overlap flag when pruning binaries by overlap",
			options: Catalog{
				Package:       packageConfig{ExcludeBinaryOverlapByOwnership: true},
				Relationships: relationshipsConfig{PackageFileOwnershipOverlap: false},
			},
			wantErr: assert.Error,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if tt.wantErr == nil {
				tt.wantErr = assert.NoError
			}
			tt.wantErr(t, tt.options.PostLoad(), fmt.Sprintf("PostLoad()"))
			if tt.assert != nil {
				tt.assert(t, tt.options)
			}
		})
	}
}

func TestFlatten(t *testing.T) {
	tests := []struct {
		name     string
		input    []string
		expected []string
	}{
		{
			name:     "preserves order of comma-separated values",
			input:    []string{"registry,docker,oci-dir"},
			expected: []string{"registry", "docker", "oci-dir"},
		},
		{
			name:     "preserves order across multiple entries",
			input:    []string{"registry,docker", "oci-dir"},
			expected: []string{"registry", "docker", "oci-dir"},
		},
		{
			name:     "trims whitespace",
			input:    []string{"  registry  ,  docker  ", "  oci-dir  "},
			expected: []string{"registry", "docker", "oci-dir"},
		},
		{
			name:     "handles single value",
			input:    []string{"registry"},
			expected: []string{"registry"},
		},
		{
			name:     "handles empty input",
			input:    []string{},
			expected: nil,
		},
		{
			name:     "preserves reverse alphabetical order",
			input:    []string{"zebra,yankee,xray"},
			expected: []string{"zebra", "yankee", "xray"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := Flatten(tt.input)
			assert.Equal(t, tt.expected, got)
		})
	}
}

func TestFlattenAndSort(t *testing.T) {
	tests := []struct {
		name     string
		input    []string
		expected []string
	}{
		{
			name:     "sorts comma-separated values",
			input:    []string{"registry,docker,oci-dir"},
			expected: []string{"docker", "oci-dir", "registry"},
		},
		{
			name:     "sorts across multiple entries",
			input:    []string{"registry,docker", "oci-dir"},
			expected: []string{"docker", "oci-dir", "registry"},
		},
		{
			name:     "trims whitespace and sorts",
			input:    []string{"  registry  ,  docker  ", "  oci-dir  "},
			expected: []string{"docker", "oci-dir", "registry"},
		},
		{
			name:     "handles single value",
			input:    []string{"registry"},
			expected: []string{"registry"},
		},
		{
			name:     "handles empty input",
			input:    []string{},
			expected: nil,
		},
		{
			name:     "sorts reverse alphabetical order",
			input:    []string{"zebra,yankee,xray"},
			expected: []string{"xray", "yankee", "zebra"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := FlattenAndSort(tt.input)
			assert.Equal(t, tt.expected, got)
		})
	}
}

func Test_enrichmentEnabled_experimental(t *testing.T) {
	tests := []struct {
		directives string
		expected   *bool
	}{
		{directives: "", expected: nil},
		{directives: "all", expected: nil},
		{directives: "golang,java", expected: nil},
		{directives: "attestations", expected: ptr(true)},
		{directives: "+attestations", expected: ptr(true)},
		{directives: "all,attestations", expected: ptr(true)},
		{directives: "attestations,-attestations", expected: ptr(false)},
		{directives: "none", expected: ptr(false)},
		{directives: "none,attestations", expected: ptr(true)},
		{directives: "attestations=build.att.json", expected: ptr(true)},
		{directives: "attestations=a.json,-attestations", expected: ptr(false)},
		{directives: "attestationsx=a.json", expected: nil},
	}

	for _, test := range tests {
		t.Run(test.directives, func(t *testing.T) {
			got := enrichmentEnabled(FlattenAndSort([]string{test.directives}), true, task.Attestations)
			assert.Equal(t, test.expected, got)
		})
	}
}

func Test_enrichmentValues(t *testing.T) {
	tests := []struct {
		directives []string
		values     []string
	}{
		{directives: nil},
		{directives: []string{"attestations"}},
		{directives: []string{"attestations="}},
		{directives: []string{"attestations=build.att.json"}, values: []string{"build.att.json"}},
		{directives: []string{"+attestations=ci/*.intoto.json"}, values: []string{"ci/*.intoto.json"}},
		{directives: []string{"attestations=a.json", "attestations=b.json"}, values: []string{"a.json", "b.json"}},
		{directives: []string{"attestationsx=a.json"}},
	}

	for _, test := range tests {
		t.Run(strings.Join(test.directives, " "), func(t *testing.T) {
			assert.Equal(t, test.values, enrichmentValues(FlattenAndSort(test.directives), task.Attestations))
		})
	}
}

func Test_sbomitConfig_attestationsFromConfigAndCLI(t *testing.T) {
	cfg := sbomitConfig{Attestations: []string{"from-config.att.json"}}
	got := cfg.ToSBOMitConfig(true, []string{"from-cli.att.json"})
	assert.True(t, got.Enabled)
	assert.Equal(t, []string{"from-config.att.json", "from-cli.att.json"}, got.Attestations)
	assert.Equal(t, []string{"from-config.att.json"}, cfg.Attestations, "the config is not modified")
}

func Test_enrichmentEnabled(t *testing.T) {
	tests := []struct {
		directives string
		test       string
		expected   *bool
	}{
		{
			directives: "",
			test:       "java",
			expected:   nil,
		},
		{
			directives: "none",
			test:       "java",
			expected:   ptr(false),
		},
		{
			directives: "none,+java",
			test:       "java",
			expected:   ptr(true),
		},
		{
			directives: "all,none",
			test:       "java",
			expected:   ptr(false),
		},
		{
			directives: "all",
			test:       "java",
			expected:   ptr(true),
		},
		{
			directives: "golang,js",
			test:       "java",
			expected:   nil,
		},
		{
			directives: "golang,-js,java",
			test:       "java",
			expected:   ptr(true),
		},
		{
			directives: "golang,js,-java",
			test:       "java",
			expected:   ptr(false),
		},
		{
			directives: "all",
			test:       "java",
			expected:   ptr(true),
		},
		{
			directives: "all,-java",
			test:       "java",
			expected:   ptr(false),
		},
	}

	for _, test := range tests {
		t.Run(test.directives, func(t *testing.T) {
			got := enrichmentEnabled(FlattenAndSort([]string{test.directives}), false, test.test)
			assert.Equal(t, test.expected, got)
		})
	}
}
