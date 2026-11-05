package capabilities

import (
	"slices"

	"github.com/anchore/syft/syft/exp/capabilities"
)

// cloneCatalogerEntry deep copies an entry so that callers can never modify the shared, cached capabilities document.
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
