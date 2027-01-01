package homebrew

import (
	"io"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/anchore/syft/syft/file"
)

func TestLicenseExpressionFromStanza(t *testing.T) {
	tests := []struct {
		name     string
		stanza   string
		expected string
	}{
		{
			name:     "single license",
			stanza:   `"MIT"`,
			expected: "MIT",
		},
		{
			name:     "single license with trailing comment",
			stanza:   `"BSD-3-Clause" # see COPYING`,
			expected: "BSD-3-Clause",
		},
		{
			name:     "single license with parentheses",
			stanza:   `("MIT")`,
			expected: "MIT",
		},
		{
			name:     "non-SPDX value is kept as-is",
			stanza:   `"Apache License 2.0"`,
			expected: "Apache License 2.0",
		},
		{
			name:     "any_of",
			stanza:   `any_of: ["Apache-2.0", "MIT"]`,
			expected: "Apache-2.0 OR MIT",
		},
		{
			name:     "all_of",
			stanza:   `all_of: ["GPL-2.0-or-later", "LGPL-2.1-or-later"]`,
			expected: "GPL-2.0-or-later AND LGPL-2.1-or-later",
		},
		{
			name:     "trailing comma",
			stanza:   `any_of: ["Apache-2.0", "MIT",]`,
			expected: "Apache-2.0 OR MIT",
		},
		{
			name:     "single element list",
			stanza:   `any_of: ["MIT"]`,
			expected: "MIT",
		},
		{
			name:     "nested compound expression",
			stanza:   `all_of: ["MIT", any_of: ["0BSD", "Zlib"]]`,
			expected: "MIT AND (0BSD OR Zlib)",
		},
		{
			name:     "license with exception",
			stanza:   `"Apache-2.0" => { with: "LLVM-exception" }`,
			expected: "Apache-2.0 WITH LLVM-exception",
		},
		{
			name:     "exception inside compound expression",
			stanza:   `any_of: ["MIT", "GPL-2.0-only" => { with: "Classpath-exception-2.0" }]`,
			expected: "MIT OR GPL-2.0-only WITH Classpath-exception-2.0",
		},
		{
			name:     "single quoted strings",
			stanza:   `any_of: ['Apache-2.0', 'MIT']`,
			expected: "Apache-2.0 OR MIT",
		},
		{
			name:     "symbol is not converted",
			stanza:   `:public_domain`,
			expected: "",
		},
		{
			name:     "symbol inside compound expression is not converted",
			stanza:   `any_of: ["MIT", :public_domain]`,
			expected: "",
		},
		{
			name:     "unknown key",
			stanza:   `one_of: ["MIT", "Apache-2.0"]`,
			expected: "",
		},
		{
			name:     "unterminated string",
			stanza:   `"MIT`,
			expected: "",
		},
		{
			name:     "unterminated list",
			stanza:   `any_of: ["MIT", "Apache-2.0"`,
			expected: "",
		},
		{
			name:     "empty string",
			stanza:   `""`,
			expected: "",
		},
		{
			name:     "empty stanza",
			stanza:   ``,
			expected: "",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.expected, licenseExpressionFromStanza(tt.stanza))
		})
	}
}

func TestParseFormulaFile_MultiLineLicense(t *testing.T) {
	content := `class Example < Formula
  desc "An example formula"
  homepage "https://example.com"
  license all_of: [
    "BSD-3-Clause",
    any_of: ["GPL-2.0-only", "GPL-3.0-only"], # pick one
  ]
  version "1.0.0"
  name "example"
end
`
	reader := file.NewLocationReadCloser(file.NewLocation("example.rb"), io.NopCloser(strings.NewReader(content)))

	pd, err := parseFormulaFile(reader)
	require.NoError(t, err)
	require.NotNil(t, pd)

	assert.Equal(t, "BSD-3-Clause AND (GPL-2.0-only OR GPL-3.0-only)", pd.License)
	// lines after the license stanza must still be parsed
	assert.Equal(t, "example", pd.Name)
	assert.Equal(t, "1.0.0", pd.Version)
}
