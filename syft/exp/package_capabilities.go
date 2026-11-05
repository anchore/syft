package exp

import (
	"fmt"
	"slices"
	"sort"

	internalcaps "github.com/anchore/syft/internal/capabilities"
	"github.com/anchore/syft/internal/log"
	"github.com/anchore/syft/internal/task"
	"github.com/anchore/syft/syft/exp/capabilities"
	"github.com/anchore/syft/syft/pkg"
	// registers the embedded capabilities.yaml files with internal/capabilities via init()
	_ "github.com/anchore/syft/syft/pkg/cataloger"
)

func init() {
	// lets the selectable package cataloger decorator answer capabilities.Provider for built-in catalogers
	task.PackageCatalogerCapabilitiesByName = capabilitiesByName
}

// AllPackageCatalogerCapabilities returns the capabilities.yaml entries for all package catalogers, sorted by name.
// Every call returns a fresh copy, so callers may modify the result.
func AllPackageCatalogerCapabilities() ([]capabilities.CatalogerEntry, error) {
	entries, err := internalcaps.Packages()
	if err != nil {
		return nil, fmt.Errorf("unable to load package cataloger capabilities: %w", err)
	}

	result := make([]capabilities.CatalogerEntry, 0, len(entries))
	for _, entry := range entries {
		result = append(result, cloneCatalogerEntry(entry))
	}

	sort.Slice(result, func(i, j int) bool {
		return result[i].Name < result[j].Name
	})

	return result, nil
}

// PackageCatalogerCapabilities describes the given package cataloger without constructing it: the cataloger's own
// description if it implements capabilities.Provider (every cataloger returned by this package does), otherwise its
// capabilities.yaml entry by name. Catalogers with neither, e.g. custom catalogers that don't implement
// capabilities.Provider, return false. The entry is always reported under the cataloger's name.
func PackageCatalogerCapabilities(c pkg.Cataloger) (capabilities.CatalogerEntry, bool) {
	if c == nil {
		return capabilities.CatalogerEntry{}, false
	}
	if p, ok := c.(capabilities.Provider); ok {
		entry, ok := p.Capabilities()
		if ok {
			entry.Name = c.Name()
		}
		return entry, ok
	}
	return capabilitiesByName(c.Name())
}

func capabilitiesByName(name string) (capabilities.CatalogerEntry, bool) {
	entries, err := internalcaps.Packages()
	if err != nil {
		log.WithFields("error", err).Warn("unable to load package cataloger capabilities")
		return capabilities.CatalogerEntry{}, false
	}
	for _, entry := range entries {
		if entry.Name == name {
			return cloneCatalogerEntry(entry), true
		}
	}
	return capabilities.CatalogerEntry{}, false
}

func cloneCatalogerEntry(entry capabilities.CatalogerEntry) capabilities.CatalogerEntry {
	return capabilities.CatalogerEntry{
		Ecosystem:       entry.Ecosystem,
		Name:            entry.Name,
		Type:            entry.Type,
		Source:          entry.Source,
		Config:          entry.Config,
		Selectors:       slices.Clone(entry.Selectors),
		Parsers:         convert(entry.Parsers, cloneParser),
		Detectors:       convert(entry.Detectors, cloneDetector),
		MetadataTypes:   slices.Clone(entry.MetadataTypes),
		PackageTypes:    slices.Clone(entry.PackageTypes),
		PURLTypes:       slices.Clone(entry.PURLTypes),
		JSONSchemaTypes: slices.Clone(entry.JSONSchemaTypes),
		Capabilities:    cloneCapabilitySet(entry.Capabilities),
	}
}

func cloneParser(parser capabilities.Parser) capabilities.Parser {
	return capabilities.Parser{
		Function:        parser.Function,
		Detector:        cloneDetector(parser.Detector),
		MetadataTypes:   slices.Clone(parser.MetadataTypes),
		PackageTypes:    slices.Clone(parser.PackageTypes),
		PURLTypes:       slices.Clone(parser.PURLTypes),
		JSONSchemaTypes: slices.Clone(parser.JSONSchemaTypes),
		Capabilities:    cloneCapabilitySet(parser.Capabilities),
	}
}

func cloneDetector(detector capabilities.Detector) capabilities.Detector {
	return capabilities.Detector{
		Method:     detector.Method,
		Criteria:   slices.Clone(detector.Criteria),
		Conditions: convert(detector.Conditions, cloneDetectorCondition),
		Packages:   convert(detector.Packages, cloneDetectorPackageInfo),
		Comment:    detector.Comment,
	}
}

func cloneDetectorCondition(condition capabilities.DetectorCondition) capabilities.DetectorCondition {
	return capabilities.DetectorCondition{
		When:    cloneMap(condition.When),
		Comment: condition.Comment,
	}
}

func cloneDetectorPackageInfo(packageInfo capabilities.DetectorPackageInfo) capabilities.DetectorPackageInfo {
	return capabilities.DetectorPackageInfo{
		Class: packageInfo.Class,
		Name:  packageInfo.Name,
		PURL:  packageInfo.PURL,
		CPEs:  slices.Clone(packageInfo.CPEs),
		Type:  packageInfo.Type,
	}
}

func cloneCapabilitySet(set capabilities.CapabilitySet) capabilities.CapabilitySet {
	return capabilities.CapabilitySet(convert(set, cloneCapabilityField))
}

func cloneCapabilityField(field capabilities.CapabilityField) capabilities.CapabilityField {
	return capabilities.CapabilityField{
		Name:       field.Name,
		Default:    cloneValue(field.Default),
		Conditions: convert(field.Conditions, cloneCapabilityCondition),
		Evidence:   slices.Clone(field.Evidence),
		Comment:    field.Comment,
	}
}

func cloneCapabilityCondition(condition capabilities.CapabilityCondition) capabilities.CapabilityCondition {
	return capabilities.CapabilityCondition{
		When:    cloneMap(condition.When),
		Value:   cloneValue(condition.Value),
		Comment: condition.Comment,
	}
}

func convert[In any, Out any, Slice ~[]In](values Slice, convertValue func(In) Out) []Out {
	if values == nil {
		return nil
	}

	result := make([]Out, 0, len(values))
	for _, value := range values {
		result = append(result, convertValue(value))
	}
	return result
}

func cloneMap(values map[string]any) map[string]any {
	if values == nil {
		return nil
	}

	result := make(map[string]any, len(values))
	for key, value := range values {
		result[key] = cloneValue(value)
	}
	return result
}

func cloneValue(value any) any {
	switch value := value.(type) {
	case []any:
		return convert(value, cloneValue)
	case []string:
		return slices.Clone(value)
	case map[string]any:
		return cloneMap(value)
	case map[any]any:
		result := make(map[any]any, len(value))
		for key, item := range value {
			result[key] = cloneValue(item)
		}
		return result
	default:
		return value
	}
}
