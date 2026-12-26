package cpegenerate

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/anchore/syft/syft/pkg"
)

func Test_candidateVendorsForPHPComposer(t *testing.T) {
	tests := []struct {
		name     string
		pkg      pkg.Package
		expected []string
	}{
		{
			name: "vendor/package name",
			pkg: pkg.Package{
				Name: "symfony/translation",
			},
			expected: []string{"symfony", "translation"},
		},
		{
			name: "name without vendor segment",
			pkg: pkg.Package{
				Name: "translation",
			},
			expected: []string{"translation"},
		},
		{
			name: "extra segments are joined into the package name",
			pkg: pkg.Package{
				Name: "acme/foo/bar",
			},
			expected: []string{"acme", "foo-bar"},
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			actual := candidateVendorsForPHPComposer(test.pkg).uniqueValues()
			assert.ElementsMatch(t, test.expected, actual)
		})
	}
}

func Test_candidateProductsForPHPComposer(t *testing.T) {
	tests := []struct {
		name     string
		pkg      pkg.Package
		expected []string
	}{
		{
			name: "vendor/package name",
			pkg: pkg.Package{
				Name: "symfony/translation",
			},
			expected: []string{"translation", "symfony-translation"},
		},
		{
			name: "name without vendor segment",
			pkg: pkg.Package{
				Name: "translation",
			},
			expected: []string{"translation"},
		},
		{
			name: "extra segments are joined into the package name",
			pkg: pkg.Package{
				Name: "acme/foo/bar",
			},
			expected: []string{"foo-bar", "acme-foo-bar"},
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			actual := candidateProductsForPHPComposer(test.pkg).uniqueValues()
			assert.ElementsMatch(t, test.expected, actual)
		})
	}
}

// Regression test for https://github.com/anchore/syft/issues/778: generated
// CPEs for composer packages used the full "vendor/package" name for both
// the vendor and product fields, producing CPEs with an escaped slash that
// cannot match NVD entries.
func TestFromPackageAttributes_PHPComposer(t *testing.T) {
	p := pkg.Package{
		Name:     "symfony/translation",
		Version:  "v4.4.2",
		Language: pkg.PHP,
		Type:     pkg.PhpComposerPkg,
	}

	cpes := FromPackageAttributes(p)
	require.NotEmpty(t, cpes)

	var actual []string
	for _, c := range cpes {
		actual = append(actual, c.Attributes.String())
		assert.NotContains(t, c.Attributes.Vendor, "/")
		assert.NotContains(t, c.Attributes.Product, "/")
		assert.False(t, strings.Contains(c.Attributes.String(), `\/`), "CPE should not contain an escaped slash: %s", c.Attributes.String())
	}

	assert.Contains(t, actual, "cpe:2.3:a:symfony:translation:v4.4.2:*:*:*:*:*:*:*")
}
