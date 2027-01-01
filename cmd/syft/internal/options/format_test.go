package options

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestFormat_PostLoad_ownedFiles(t *testing.T) {
	o := DefaultFormat()
	require.NoError(t, o.PostLoad())
	assert.Equal(t, "overlapping", o.CyclonedxJSON.OwnedFiles)
	assert.Equal(t, "overlapping", o.CyclonedxXML.OwnedFiles)

	for _, selection := range []string{"all", "overlapping", "none", ""} {
		o = DefaultFormat()
		o.CyclonedxJSON.OwnedFiles = selection
		o.CyclonedxXML.OwnedFiles = selection
		require.NoError(t, o.PostLoad())
	}

	o = DefaultFormat()
	o.CyclonedxJSON.OwnedFiles = "some"
	require.ErrorContains(t, o.PostLoad(), `format.cyclonedx-json: invalid owned files selection: "some"`)

	o = DefaultFormat()
	o.CyclonedxXML.OwnedFiles = "some"
	require.ErrorContains(t, o.PostLoad(), `format.cyclonedx-xml: invalid owned files selection: "some"`)
}
