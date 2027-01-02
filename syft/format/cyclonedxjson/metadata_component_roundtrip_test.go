package cyclonedxjson_test

import (
	"bytes"
	"strings"
	"testing"

	"github.com/CycloneDX/cyclonedx-go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/anchore/syft/syft/format/cyclonedxjson"
	"github.com/anchore/syft/syft/format/cyclonedxxml"
)

func TestMetadataLibraryComponentRoundTripXMLToJSONToXML(t *testing.T) {
	inputXML := `<?xml version="1.0" encoding="UTF-8"?>
<bom xmlns="http://cyclonedx.org/schema/bom/1.5" serialNumber="urn:uuid:3e671687-395b-41f5-a30f-a58921a69b79" version="1">
  <metadata>
    <component type="library" bom-ref="pkg:maven/com.example/my-lib@2.1.0">
      <supplier>
        <name>Example Org</name>
      </supplier>
      <group>com.example</group>
      <name>my-lib</name>
      <version>2.1.0</version>
      <purl>pkg:maven/com.example/my-lib@2.1.0</purl>
    </component>
  </metadata>
  <components>
    <component type="library" bom-ref="pkg:maven/org.slf4j/slf4j-api@2.0.9">
      <group>org.slf4j</group>
      <name>slf4j-api</name>
      <version>2.0.9</version>
      <purl>pkg:maven/org.slf4j/slf4j-api@2.0.9</purl>
    </component>
  </components>
</bom>`

	xmlFmt := cyclonedxxml.NewFormatDecoder()
	s1, _, _, err := xmlFmt.Decode(strings.NewReader(inputXML))
	require.NoError(t, err)
	require.NotNil(t, s1)

	// Convert decoded XML SBOM -> CycloneDX JSON
	jsonEnc, err := cyclonedxjson.NewFormatEncoderWithConfig(cyclonedxjson.DefaultEncoderConfig())
	require.NoError(t, err)

	var jsonBuf bytes.Buffer
	require.NoError(t, jsonEnc.Encode(&jsonBuf, *s1))

	var jsonBOM cyclonedx.BOM
	require.NoError(t, cyclonedx.NewBOMDecoder(bytes.NewReader(jsonBuf.Bytes()), cyclonedx.BOMFileFormatJSON).Decode(&jsonBOM))
	require.NotNil(t, jsonBOM.Metadata)
	require.NotNil(t, jsonBOM.Metadata.Component)
	assert.Equal(t, cyclonedx.ComponentTypeLibrary, jsonBOM.Metadata.Component.Type)
	assert.Equal(t, "pkg:maven/com.example/my-lib@2.1.0", jsonBOM.Metadata.Component.BOMRef)
	assert.Equal(t, "com.example", jsonBOM.Metadata.Component.Group)
	assert.Equal(t, "my-lib", jsonBOM.Metadata.Component.Name)
	assert.Equal(t, "2.1.0", jsonBOM.Metadata.Component.Version)
	assert.Equal(t, "pkg:maven/com.example/my-lib@2.1.0", jsonBOM.Metadata.Component.PackageURL)
	require.NotNil(t, jsonBOM.Metadata.Component.Supplier)
	assert.Equal(t, "Example Org", jsonBOM.Metadata.Component.Supplier.Name)
	// Root metadata component must not be duplicated into components list.
	require.NotNil(t, jsonBOM.Components)
	assert.Len(t, *jsonBOM.Components, 1)
	assert.Equal(t, "slf4j-api", (*jsonBOM.Components)[0].Name)

	// Convert JSON -> XML and verify metadata.component still survives round-trip.
	jsonDec := cyclonedxjson.NewFormatDecoder()
	s2, _, _, err := jsonDec.Decode(bytes.NewReader(jsonBuf.Bytes()))
	require.NoError(t, err)

	xmlEnc, err := cyclonedxxml.NewFormatEncoderWithConfig(cyclonedxxml.DefaultEncoderConfig())
	require.NoError(t, err)

	var xmlBuf bytes.Buffer
	require.NoError(t, xmlEnc.Encode(&xmlBuf, *s2))

	var xmlBOM cyclonedx.BOM
	require.NoError(t, cyclonedx.NewBOMDecoder(bytes.NewReader(xmlBuf.Bytes()), cyclonedx.BOMFileFormatXML).Decode(&xmlBOM))
	require.NotNil(t, xmlBOM.Metadata)
	require.NotNil(t, xmlBOM.Metadata.Component)
	assert.Equal(t, cyclonedx.ComponentTypeLibrary, xmlBOM.Metadata.Component.Type)
	assert.Equal(t, "my-lib", xmlBOM.Metadata.Component.Name)
	assert.Equal(t, "2.1.0", xmlBOM.Metadata.Component.Version)
	assert.Equal(t, "pkg:maven/com.example/my-lib@2.1.0", xmlBOM.Metadata.Component.PackageURL)
}
