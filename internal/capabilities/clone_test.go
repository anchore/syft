package capabilities

import (
	"reflect"
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/anchore/syft/syft/exp/capabilities"
)

func TestCloneCatalogerEntryCopiesAllFields(t *testing.T) {
	entry := capabilities.CatalogerEntry{
		Ecosystem: "test-ecosystem",
		Name:      "test-cataloger",
		Type:      "generic",
		Source: capabilities.Source{
			File:     "some/file.go",
			Function: "NewCataloger",
		},
		Config:    "test.Config",
		Selectors: []string{"test", "package"},
		Parsers: []capabilities.Parser{
			{
				Function: "parseThing",
				Detector: capabilities.Detector{
					Method:   capabilities.GlobDetection,
					Criteria: []string{"**/thing.lock"},
					Conditions: []capabilities.DetectorCondition{
						{When: map[string]any{"Enabled": true}, Comment: "condition comment"},
					},
					Packages: []capabilities.DetectorPackageInfo{
						{Class: "class", Name: "name", PURL: "pkg:generic/name", CPEs: []string{"cpe:/a:name"}, Type: "TestPkg"},
					},
					Comment: "detector comment",
				},
				MetadataTypes:   []string{"ThingMetadata"},
				PackageTypes:    []string{"thing"},
				PURLTypes:       []string{"generic"},
				JSONSchemaTypes: []string{"ThingMetadata"},
				Capabilities: capabilities.CapabilitySet{
					{
						Name:       "license",
						Default:    false,
						Conditions: []capabilities.CapabilityCondition{{When: map[string]any{"Enabled": true}, Value: true, Comment: "capability condition"}},
						Evidence:   []string{"file.go:12"},
						Comment:    "capability comment",
					},
				},
			},
		},
		Detectors: []capabilities.Detector{
			{
				Method:     capabilities.MIMETypeDetection,
				Criteria:   []string{"application/x-test"},
				Conditions: []capabilities.DetectorCondition{{When: map[string]any{"Other": "x"}, Comment: "top condition"}},
				Packages:   []capabilities.DetectorPackageInfo{{Class: "c", Name: "n", PURL: "pkg:generic/n", CPEs: []string{"cpe:/a:n"}, Type: "T"}},
				Comment:    "top detector",
			},
		},
		MetadataTypes:   []string{"TopMetadata"},
		PackageTypes:    []string{"top"},
		PURLTypes:       []string{"top-purl"},
		JSONSchemaTypes: []string{"TopMetadata"},
		Capabilities: capabilities.CapabilitySet{
			{
				Name:       "dependency.depth",
				Default:    []any{"direct"},
				Conditions: []capabilities.CapabilityCondition{{When: map[string]any{"Deep": true}, Value: []any{"direct", "indirect"}, Comment: "c"}},
				Evidence:   []string{"other.go:1"},
				Comment:    "top capability",
			},
		},
	}

	// every field must be set in the fixture, otherwise a field added to the model (and not cloned) would go unnoticed
	assertNoZeroFields(t, reflect.ValueOf(entry), "CatalogerEntry")

	assert.Equal(t, entry, CloneCatalogerEntry(entry))
}

func assertNoZeroFields(t *testing.T, v reflect.Value, path string) {
	t.Helper()
	switch v.Kind() {
	case reflect.Struct:
		for i := 0; i < v.NumField(); i++ {
			assertNoZeroFields(t, v.Field(i), path+"."+v.Type().Field(i).Name)
		}
	case reflect.Slice:
		if v.Len() == 0 {
			t.Errorf("%s is empty in the test fixture", path)
			return
		}
		for i := 0; i < v.Len(); i++ {
			assertNoZeroFields(t, v.Index(i), path)
		}
	default:
		if v.IsZero() {
			t.Errorf("%s is zero in the test fixture", path)
		}
	}
}

func TestCloneCatalogerEntryDoesNotShareMutableData(t *testing.T) {
	entry := capabilities.CatalogerEntry{
		Selectors: []string{"selector"},
		Detectors: []capabilities.Detector{
			{
				Criteria: []string{"**/file"},
				Conditions: []capabilities.DetectorCondition{
					{When: map[string]any{"nested": []any{map[string]any{"key": "value"}}}},
				},
			},
		},
		Capabilities: capabilities.CapabilitySet{
			{
				Default: []any{map[string]any{"key": "value"}},
				Conditions: []capabilities.CapabilityCondition{
					{
						When:  map[string]any{"values": []string{"one"}},
						Value: map[string]any{"items": []any{"one"}},
					},
				},
			},
		},
	}

	got := CloneCatalogerEntry(entry)
	got.Selectors[0] = "changed"
	got.Detectors[0].Criteria[0] = "changed"
	got.Detectors[0].Conditions[0].When["nested"].([]any)[0].(map[string]any)["key"] = "changed"
	got.Capabilities[0].Default.([]any)[0].(map[string]any)["key"] = "changed"
	got.Capabilities[0].Conditions[0].When["values"].([]string)[0] = "changed"
	got.Capabilities[0].Conditions[0].Value.(map[string]any)["items"].([]any)[0] = "changed"

	assert.Equal(t, []string{"selector"}, entry.Selectors)
	assert.Equal(t, []string{"**/file"}, entry.Detectors[0].Criteria)
	assert.Equal(t, "value", entry.Detectors[0].Conditions[0].When["nested"].([]any)[0].(map[string]any)["key"])
	assert.Equal(t, "value", entry.Capabilities[0].Default.([]any)[0].(map[string]any)["key"])
	assert.Equal(t, "one", entry.Capabilities[0].Conditions[0].When["values"].([]string)[0])
	assert.Equal(t, "one", entry.Capabilities[0].Conditions[0].Value.(map[string]any)["items"].([]any)[0])
}
