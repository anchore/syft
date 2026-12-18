package options

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func Test_javaConfig_mavenExcludeScopes(t *testing.T) {
	tests := []struct {
		name     string
		cfg      javaConfig
		expected []string
	}{
		{
			name:     "no scopes are excluded by default",
			cfg:      defaultJavaConfig(),
			expected: nil,
		},
		{
			name:     "configured scopes reach the java cataloger config",
			cfg:      javaConfig{MavenExcludeScopes: []string{"test", "provided"}},
			expected: []string{"test", "provided"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			catalog := DefaultCatalog()
			catalog.Java = tt.cfg

			actual := catalog.ToPackagesConfig().JavaArchive.MavenExcludeScopes
			assert.Equal(t, tt.expected, actual)
		})
	}
}
