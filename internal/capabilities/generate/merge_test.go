package main

import (
	"os"
	"os/exec"
	"testing"

	"github.com/google/go-cmp/cmp"
	"github.com/stretchr/testify/require"

	internalcaps "github.com/anchore/syft/internal/capabilities"
	"github.com/anchore/syft/internal/capabilities/internal"
	"github.com/anchore/syft/syft/exp/capabilities"
	"github.com/anchore/syft/syft/pkg/cataloger/binary"
)

// TestCapabilitiesAreUpToDate verifies that cataloger/*/capabilities.yaml files are up to date by running regeneration and checking
// for uncommitted changes. This test only runs in CI to catch cases where code changed but capabilities weren't regenerated.
func TestCapabilitiesAreUpToDate(t *testing.T) {
	checkCompletenessTestsEnabled(t)

	if os.Getenv("CI") == "" {
		t.Skip("skipping regeneration test in local environment")
	}

	repoRoot, err := internal.RepoRoot()
	require.NoError(t, err)

	catalogerDir := internal.CatalogerDir(repoRoot)

	// regenerate should not fail
	_, err = RegenerateCapabilities(catalogerDir, repoRoot)
	require.NoError(t, err)

	// verify files haven't changed (i.e., they were already up to date)
	cmd := exec.Command("git", "diff", "--exit-code", catalogerDir)
	cmd.Dir = repoRoot
	err = cmd.Run()
	require.NoError(t, err, "cataloger/*/capabilities.yaml files have uncommitted changes after regeneration. Run 'go generate ./internal/capabilities' locally and commit the changes.")
}

func TestMergeConfigSections(t *testing.T) {
	tests := []struct {
		name               string
		existingDoc        *internalcaps.Document
		newConfigs         map[string]internalcaps.CatalogerConfigEntry
		newAppConfigs      []internalcaps.ApplicationConfigField
		expectedConfigs    map[string]internalcaps.CatalogerConfigEntry
		expectedAppConfigs []internalcaps.ApplicationConfigField
		description        string
	}{
		{
			name:        "new configs replace existing configs",
			description: "configs and app-config are AUTO-GENERATED, so new data should completely replace old",
			existingDoc: &internalcaps.Document{
				Configs: map[string]internalcaps.CatalogerConfigEntry{
					"golang.OldConfig": {
						Fields: []internalcaps.CatalogerConfigFieldEntry{
							{Key: "OldField", Description: "old field"},
						},
					},
				},
				ApplicationConfig: []internalcaps.ApplicationConfigField{
					{Key: "golang.old-config", Description: "old config"},
				},
				Catalogers: []capabilities.CatalogerEntry{},
			},
			newConfigs: map[string]internalcaps.CatalogerConfigEntry{
				"golang.CatalogerConfig": {
					Fields: []internalcaps.CatalogerConfigFieldEntry{
						{Key: "SearchLocalModCacheLicenses", Description: "search local mod cache", AppKey: "golang.search-local-mod-cache-licenses"},
					},
				},
			},
			newAppConfigs: []internalcaps.ApplicationConfigField{
				{Key: "golang.search-local-mod-cache-licenses", Description: "Search licenses in local mod cache", DefaultValue: false},
			},
			expectedConfigs: map[string]internalcaps.CatalogerConfigEntry{
				"golang.CatalogerConfig": {
					Fields: []internalcaps.CatalogerConfigFieldEntry{
						{Key: "SearchLocalModCacheLicenses", Description: "search local mod cache", AppKey: "golang.search-local-mod-cache-licenses"},
					},
				},
			},
			expectedAppConfigs: []internalcaps.ApplicationConfigField{
				{Key: "golang.search-local-mod-cache-licenses", Description: "Search licenses in local mod cache", DefaultValue: false},
			},
		},
		{
			name:        "empty new configs clears existing configs",
			description: "if no configs are discovered, the sections should be empty (not nil)",
			existingDoc: &internalcaps.Document{
				Configs: map[string]internalcaps.CatalogerConfigEntry{
					"golang.OldConfig": {
						Fields: []internalcaps.CatalogerConfigFieldEntry{
							{Key: "OldField", Description: "old field"},
						},
					},
				},
				ApplicationConfig: []internalcaps.ApplicationConfigField{
					{Key: "golang.old-config", Description: "old config"},
				},
				Catalogers: []capabilities.CatalogerEntry{},
			},
			newConfigs:         map[string]internalcaps.CatalogerConfigEntry{},
			newAppConfigs:      []internalcaps.ApplicationConfigField{},
			expectedConfigs:    map[string]internalcaps.CatalogerConfigEntry{},
			expectedAppConfigs: []internalcaps.ApplicationConfigField{},
		},
		{
			name:        "nil existing configs are replaced with new configs",
			description: "first-time generation should populate configs",
			existingDoc: &internalcaps.Document{
				Catalogers: []capabilities.CatalogerEntry{},
			},
			newConfigs: map[string]internalcaps.CatalogerConfigEntry{
				"python.CatalogerConfig": {
					Fields: []internalcaps.CatalogerConfigFieldEntry{
						{Key: "GuessUnpinnedRequirements", Description: "guess unpinned reqs", AppKey: "python.guess-unpinned-requirements"},
					},
				},
			},
			newAppConfigs: []internalcaps.ApplicationConfigField{
				{Key: "python.guess-unpinned-requirements", Description: "Guess unpinned requirements", DefaultValue: false},
			},
			expectedConfigs: map[string]internalcaps.CatalogerConfigEntry{
				"python.CatalogerConfig": {
					Fields: []internalcaps.CatalogerConfigFieldEntry{
						{Key: "GuessUnpinnedRequirements", Description: "guess unpinned reqs", AppKey: "python.guess-unpinned-requirements"},
					},
				},
			},
			expectedAppConfigs: []internalcaps.ApplicationConfigField{
				{Key: "python.guess-unpinned-requirements", Description: "Guess unpinned requirements", DefaultValue: false},
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// use mergeDiscoveredWithExisting to properly test the integration
			updated, _, _ := mergeDiscoveredWithExisting(
				map[string]DiscoveredCataloger{},
				map[string][]string{},
				map[string][]string{},
				[]binary.Classifier{},
				[]internalcaps.CatalogerInfo{},
				tt.existingDoc,
				tt.newConfigs,
				tt.newAppConfigs,
				map[string]string{},
			)

			// verify configs were replaced (not merged)
			if diff := cmp.Diff(tt.expectedConfigs, updated.Configs); diff != "" {
				t.Errorf("Configs mismatch (-want +got):\n%s", diff)
			}

			// verify app-configs were replaced (not merged)
			if diff := cmp.Diff(tt.expectedAppConfigs, updated.ApplicationConfig); diff != "" {
				t.Errorf("ApplicationConfig mismatch (-want +got):\n%s", diff)
			}
		})
	}
}

func TestMergeCatalogerConfigField(t *testing.T) {
	tests := []struct {
		name                    string
		existingEntry           capabilities.CatalogerEntry
		discoveredInfo          DiscoveredCataloger
		catalogerConfigMappings map[string]string
		expectedConfig          string
	}{
		{
			name: "config field is updated from discovered data",
			existingEntry: capabilities.CatalogerEntry{
				Name:   "go-module-binary-cataloger",
				Config: "", // was empty
			},
			discoveredInfo: DiscoveredCataloger{
				Name: "go-module-binary-cataloger",
				Type: "generic",
			},
			catalogerConfigMappings: map[string]string{
				"go-module-binary-cataloger": "golang.CatalogerConfig",
			},
			expectedConfig: "golang.CatalogerConfig",
		},
		{
			name: "config field is replaced if different",
			existingEntry: capabilities.CatalogerEntry{
				Name:   "go-module-binary-cataloger",
				Config: "golang.OldConfig",
			},
			discoveredInfo: DiscoveredCataloger{
				Name: "go-module-binary-cataloger",
				Type: "generic",
			},
			catalogerConfigMappings: map[string]string{
				"go-module-binary-cataloger": "golang.NewConfig",
			},
			expectedConfig: "golang.NewConfig",
		},
		{
			name: "config field is cleared if no mapping exists",
			existingEntry: capabilities.CatalogerEntry{
				Name:   "go-module-binary-cataloger",
				Config: "golang.OldConfig",
			},
			discoveredInfo: DiscoveredCataloger{
				Name: "go-module-binary-cataloger",
				Type: "generic",
			},
			catalogerConfigMappings: map[string]string{},
			expectedConfig:          "",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// simulate updateEntry which should update the Config field
			updated, _, _ := updateEntry(&tt.existingEntry, tt.discoveredInfo, nil, tt.catalogerConfigMappings)

			require.Equal(t, tt.expectedConfig, updated.Config)
		})
	}
}

func TestMergePreservesManualCapabilities(t *testing.T) {
	// ensure that while we update configs (AUTO-GENERATED),
	// we still preserve capabilities (MANUAL)
	existingDoc := &internalcaps.Document{
		Configs: map[string]internalcaps.CatalogerConfigEntry{
			"golang.OldConfig": {
				Fields: []internalcaps.CatalogerConfigFieldEntry{
					{Key: "OldField", Description: "old"},
				},
			},
		},
		Catalogers: []capabilities.CatalogerEntry{
			{
				Name: "test-cataloger",
				Type: "generic",
				Parsers: []capabilities.Parser{
					{
						Function: "parseTest",
						Capabilities: capabilities.CapabilitySet{
							{Name: "license", Default: true}, // manual value
						},
					},
				},
			},
		},
	}

	discovered := map[string]DiscoveredCataloger{
		"test-cataloger": {
			Name: "test-cataloger",
			Type: "generic",
			Parsers: []DiscoveredParser{
				{
					Function: "parseTest",
					Method:   "glob",
					Criteria: []string{"**/*.test"},
				},
			},
		},
	}

	newConfigs := map[string]internalcaps.CatalogerConfigEntry{
		"golang.NewConfig": {
			Fields: []internalcaps.CatalogerConfigFieldEntry{
				{Key: "NewField", Description: "new"},
			},
		},
	}

	updated, _, _ := mergeDiscoveredWithExisting(
		discovered,
		map[string][]string{},
		map[string][]string{},
		[]binary.Classifier{},
		[]internalcaps.CatalogerInfo{
			{Name: "test-cataloger", Selectors: []string{"test"}},
		},
		existingDoc,
		newConfigs,
		[]internalcaps.ApplicationConfigField{},
		map[string]string{},
	)

	// verify configs were replaced
	require.Len(t, updated.Configs, 1)
	_, hasOld := updated.Configs["golang.OldConfig"]
	require.False(t, hasOld, "old config should be removed")
	_, hasNew := updated.Configs["golang.NewConfig"]
	require.True(t, hasNew, "new config should be present")

	// verify capabilities were preserved
	require.Len(t, updated.Catalogers, 1)
	require.Len(t, updated.Catalogers[0].Parsers, 1)
	parser := updated.Catalogers[0].Parsers[0]
	require.Len(t, parser.Capabilities, 1)
	require.Equal(t, "license", parser.Capabilities[0].Name, "manual capability field should be preserved")
	require.Equal(t, true, parser.Capabilities[0].Default, "manual capability value should be preserved")

	// verify AUTO-GENERATED parser fields were updated
	require.Equal(t, "glob", string(parser.Detector.Method))
	require.Equal(t, []string{"**/*.test"}, parser.Detector.Criteria)
}

func TestCatalogerConfigFieldUpdatedForNewCatalogers(t *testing.T) {
	tests := []struct {
		name                    string
		catalogerName           string
		catalogerType           string
		catalogerConfigMappings map[string]string
		expectedConfig          string
	}{
		{
			name:          "new generic cataloger gets config from mapping",
			catalogerName: "go-module-binary-cataloger",
			catalogerType: "generic",
			catalogerConfigMappings: map[string]string{
				"go-module-binary-cataloger": "golang.CatalogerConfig",
			},
			expectedConfig: "golang.CatalogerConfig",
		},
		{
			name:          "new custom cataloger gets config from mapping",
			catalogerName: "java-archive-cataloger",
			catalogerType: "custom",
			catalogerConfigMappings: map[string]string{
				"java-archive-cataloger": "java.CatalogerConfig",
			},
			expectedConfig: "java.CatalogerConfig",
		},
		{
			name:                    "new cataloger without mapping has empty config",
			catalogerName:           "python-cataloger",
			catalogerType:           "generic",
			catalogerConfigMappings: map[string]string{},
			expectedConfig:          "",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// test for generic catalogers
			if tt.catalogerType == "generic" {
				discovered := map[string]DiscoveredCataloger{
					tt.catalogerName: {
						Name: tt.catalogerName,
						Type: "generic",
						Parsers: []DiscoveredParser{
							{
								Function: "parseTest",
								Method:   "glob",
								Criteria: []string{"**/*.test"},
							},
						},
					},
				}

				updated, _, _ := mergeDiscoveredWithExisting(
					discovered,
					map[string][]string{},
					map[string][]string{},
					[]binary.Classifier{},
					[]internalcaps.CatalogerInfo{
						{Name: tt.catalogerName, Selectors: []string{"test"}},
					},
					&internalcaps.Document{Catalogers: []capabilities.CatalogerEntry{}},
					map[string]internalcaps.CatalogerConfigEntry{},
					[]internalcaps.ApplicationConfigField{},
					tt.catalogerConfigMappings,
				)

				require.Len(t, updated.Catalogers, 1)
				require.Equal(t, tt.expectedConfig, updated.Catalogers[0].Config)
			}

			// test for custom catalogers
			if tt.catalogerType == "custom" {
				updated, _, _ := mergeDiscoveredWithExisting(
					map[string]DiscoveredCataloger{},
					map[string][]string{},
					map[string][]string{},
					[]binary.Classifier{},
					[]internalcaps.CatalogerInfo{
						{Name: tt.catalogerName, Selectors: []string{"test"}},
					},
					&internalcaps.Document{Catalogers: []capabilities.CatalogerEntry{}},
					map[string]internalcaps.CatalogerConfigEntry{},
					[]internalcaps.ApplicationConfigField{},
					tt.catalogerConfigMappings,
				)

				require.Len(t, updated.Catalogers, 1)
				require.Equal(t, tt.expectedConfig, updated.Catalogers[0].Config)
			}
		})
	}
}

func TestStripPURLVersion(t *testing.T) {
	tests := []struct {
		name  string
		input string
		want  string
	}{
		{
			name:  "purl with version",
			input: "pkg:generic/python@1.0.0",
			want:  "pkg:generic/python",
		},
		{
			name:  "purl without version",
			input: "pkg:generic/python",
			want:  "pkg:generic/python",
		},
		{
			name:  "purl with multiple @ signs",
			input: "pkg:generic/py@thon@1.0.0",
			want:  "pkg:generic/py@thon",
		},
		{
			name:  "empty string",
			input: "",
			want:  "",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := stripPURLVersion(tt.input)
			require.Equal(t, tt.want, got)
		})
	}
}

func TestInferEcosystem(t *testing.T) {
	tests := []struct {
		name          string
		catalogerName string
		want          string
	}{
		{
			name:          "go module cataloger",
			catalogerName: "go-module-binary-cataloger",
			want:          "go",
		},
		{
			name:          "python cataloger",
			catalogerName: "python-package-cataloger",
			want:          "python",
		},
		{
			name:          "java archive cataloger",
			catalogerName: "java-archive-cataloger",
			want:          "java",
		},
		{
			name:          "rust cargo cataloger",
			catalogerName: "rust-cargo-lock-cataloger",
			want:          "rust",
		},
		{
			name:          "javascript npm cataloger",
			catalogerName: "javascript-package-cataloger",
			want:          "javascript",
		},
		{
			name:          "ruby gem cataloger",
			catalogerName: "ruby-gemspec-cataloger",
			want:          "ruby",
		},
		{
			name:          "debian dpkg cataloger",
			catalogerName: "dpkg-db-cataloger",
			want:          "debian",
		},
		{
			name:          "alpine apk cataloger",
			catalogerName: "apk-db-cataloger",
			want:          "alpine",
		},
		{
			name:          "linux kernel cataloger",
			catalogerName: "linux-kernel-cataloger",
			want:          "kernel",
		},
		{
			name:          "binary classifier cataloger",
			catalogerName: "binary-classifier-cataloger",
			want:          "binary",
		},
		{
			name:          "github actions cataloger",
			catalogerName: "github-actions-usage-cataloger",
			want:          "github-actions",
		},
		{
			name:          "unknown cataloger defaults to other",
			catalogerName: "unknown-custom-cataloger",
			want:          "other",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := inferEcosystem(tt.catalogerName)
			require.Equal(t, tt.want, got)
		})
	}
}

func TestConvertToJSONSchemaTypesFromMetadata(t *testing.T) {
	tests := []struct {
		name          string
		metadataTypes []string
		want          []string
	}{
		{
			name:          "empty slice returns nil",
			metadataTypes: []string{},
			want:          nil,
		},
		{
			name:          "nil slice returns nil",
			metadataTypes: nil,
			want:          nil,
		},
		{
			name:          "single metadata type",
			metadataTypes: []string{"pkg.AlpmDBEntry"},
			want:          []string{"AlpmDbEntry"},
		},
		{
			name:          "multiple metadata types",
			metadataTypes: []string{"pkg.ApkDBEntry", "pkg.BinarySignature"},
			want:          []string{"ApkDbEntry", "BinarySignature"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := convertToJSONSchemaTypesFromMetadata(tt.metadataTypes)
			if diff := cmp.Diff(tt.want, got); diff != "" {
				t.Errorf("convertToJSONSchemaTypesFromMetadata() mismatch (-want +got):\n%s", diff)
			}
		})
	}
}

func TestPURLTypesFromPackageTypes(t *testing.T) {
	tests := []struct {
		name         string
		packageTypes []string
		want         []string
	}{
		{
			name:         "nil slice returns nil",
			packageTypes: nil,
			want:         nil,
		},
		{
			name:         "single package type maps to purl type",
			packageTypes: []string{"go-module"},
			want:         []string{"golang"},
		},
		{
			name:         "multiple package types are sorted",
			packageTypes: []string{"npm", "go-module"},
			want:         []string{"golang", "npm"},
		},
		{
			// java and jenkins-plugin both map to maven, so the result is deduplicated
			name:         "distinct package types collapsing to one purl type are deduplicated",
			packageTypes: []string{"java-archive", "jenkins-plugin"},
			want:         []string{"maven"},
		},
		{
			// unknown package types have no purl mapping and are skipped
			name:         "package type without a purl mapping is skipped",
			packageTypes: []string{"UnknownPackage"},
			want:         nil,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := purlTypesFromPackageTypes(tt.packageTypes)
			if diff := cmp.Diff(tt.want, got); diff != "" {
				t.Errorf("purlTypesFromPackageTypes() mismatch (-want +got):\n%s", diff)
			}
		})
	}
}
