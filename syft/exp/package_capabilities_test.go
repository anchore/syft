package exp

import (
	"sort"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestAllPackageCatalogerCapabilities(t *testing.T) {
	first, err := AllPackageCatalogerCapabilities()
	require.NoError(t, err)
	require.Greater(t, len(first), 10)

	second, err := AllPackageCatalogerCapabilities()
	require.NoError(t, err)
	require.Equal(t, len(first), len(second))

	names := make([]string, 0, len(first))
	for _, entry := range first {
		names = append(names, entry.Name)
	}
	assert.True(t, sort.StringsAreSorted(names))

	pythonIndex := -1
	for index, entry := range first {
		if entry.Name == "python-package-cataloger" {
			pythonIndex = index
			break
		}
	}
	require.NotEqual(t, -1, pythonIndex)
	require.NotEmpty(t, first[pythonIndex].Selectors)
	require.NotEmpty(t, first[pythonIndex].Parsers)
	assert.NotEmpty(t, first[pythonIndex].Parsers[0].Detector.Criteria)

	wantSelector := second[pythonIndex].Selectors[0]
	first[pythonIndex].Selectors[0] = "changed"
	assert.Equal(t, wantSelector, second[pythonIndex].Selectors[0])
}
