package options

import (
	"fmt"
	"testing"

	"github.com/stretchr/testify/assert"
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
			got := enrichmentEnabled(FlattenAndSort([]string{test.directives}), test.test)
			assert.Equal(t, test.expected, got)
		})
	}
}

func TestCatalog_ToPackagesConfig_TerraformSearchRemoteLicenses(t *testing.T) {
	tests := []struct {
		name                 string
		enrich               []string
		searchRemoteLicenses *bool
		wantTerraform        bool
		wantPython           bool
	}{
		{
			name:          "no enrichment",
			wantTerraform: false,
			wantPython:    false,
		},
		{
			name:          "all does not include terraform",
			enrich:        []string{"all"},
			wantTerraform: false,
			wantPython:    true,
		},
		{
			name:          "terraform by name",
			enrich:        []string{"terraform"},
			wantTerraform: true,
			wantPython:    false,
		},
		{
			name:          "terraform by name with plus prefix",
			enrich:        []string{"+terraform"},
			wantTerraform: true,
			wantPython:    false,
		},
		{
			name:          "all and terraform",
			enrich:        []string{"all", "terraform"},
			wantTerraform: true,
			wantPython:    true,
		},
		{
			name:          "all with terraform disabled",
			enrich:        []string{"all", "-terraform"},
			wantTerraform: false,
			wantPython:    true,
		},
		{
			name:          "none and terraform",
			enrich:        []string{"none", "terraform"},
			wantTerraform: true,
			wantPython:    false,
		},
		{
			name:                 "all with the config key enabled",
			enrich:               []string{"all"},
			searchRemoteLicenses: ptr(true),
			wantTerraform:        true,
			wantPython:           true,
		},
		{
			name:                 "terraform with the config key disabled",
			enrich:               []string{"terraform"},
			searchRemoteLicenses: ptr(false),
			wantTerraform:        false,
			wantPython:           false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := DefaultCatalog()
			cfg.Enrich = FlattenAndSort(tt.enrich)
			cfg.Terraform.SearchRemoteLicenses = tt.searchRemoteLicenses

			got := cfg.ToPackagesConfig()

			assert.Equal(t, tt.wantTerraform, got.Terraform.SearchRemoteLicenses, "terraform search-remote-licenses")
			assert.Equal(t, tt.wantPython, got.Python.SearchRemoteLicenses, "python search-remote-licenses")
		})
	}
}
