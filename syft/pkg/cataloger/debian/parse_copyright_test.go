package debian

import (
	"os"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"
	"github.com/stretchr/testify/require"

	"github.com/anchore/syft/syft/license"
)

func TestParseLicensesFromCopyright(t *testing.T) {
	tests := []struct {
		fixture  string
		expected []string
	}{
		{
			// no Format header; not machine-readable, returns nil
			fixture:  "testdata/copyright/libc6",
			expected: nil,
		},
		{
			// no Format header; not machine-readable, returns nil
			fixture:  "testdata/copyright/trilicense",
			expected: nil,
		},
		{
			fixture:  "testdata/copyright/liblzma5",
			expected: []string{"Autoconf", "GPL-2", "GPL-2+", "GPL-3", "LGPL-2", "LGPL-2.1", "LGPL-2.1+", "PD", "PD-debian", "config-h", "noderivs", "permissive-fsf", "permissive-nowarranty", "probably-PD"},
		},
		{
			fixture:  "testdata/copyright/libaudit-common",
			expected: []string{"GPL-1", "GPL-2", "LGPL-2.1"},
		},
		{
			// no Format header; not machine-readable, returns nil
			// previously this captured nonsensical values like "#", "Permission", "This", "see"
			fixture:  "testdata/copyright/python",
			expected: nil,
		},
		{
			// no Format header; not machine-readable, returns nil
			fixture:  "testdata/copyright/cuda",
			expected: nil,
		},
		{
			// no Format header; not machine-readable, returns nil
			fixture:  "testdata/copyright/dev-kit",
			expected: nil,
		},
		{
			// no Format header; not machine-readable, returns nil
			fixture:  "testdata/copyright/microsoft",
			expected: nil,
		},
		{
			// "Artistic" has no SPDX mapping, so each term is kept as its own value
			fixture:  "testdata/copyright/dep5/or",
			expected: []string{"Artistic", "GPL-1+"},
		},
		{
			// perl-base on ubuntu:22.04; previously yielded "REGCOMP,"
			fixture:  "testdata/copyright/dep5/comma-and",
			expected: []string{"Artistic", "GPL-1+", "REGCOMP"},
		},
		{
			// previously the AGPL term was lost
			fixture:  "testdata/copyright/dep5/and",
			expected: []string{"MIT AND AGPL-3.0-or-later"},
		},
		{
			// the GPL OpenSSL exception has no generic SPDX exception ID, so the term is kept as written
			fixture:  "testdata/copyright/dep5/openssl-exception",
			expected: []string{"GPL-2+ with OpenSSL exception"},
		},
		{
			fixture:  "testdata/copyright/dep5/font-exception",
			expected: []string{"GPL-2.0-or-later WITH Font-exception-2.0"},
		},
		{
			// "A or B, and C" means "(A or B) and C"
			fixture:  "testdata/copyright/dep5/comma-precedence",
			expected: []string{"(GPL-2.0-or-later OR Artistic-2.0) AND BSD-3-Clause"},
		},
		{
			// "A or B and C" means "A or (B and C)", which is also SPDX precedence
			fixture:  "testdata/copyright/dep5/and-precedence",
			expected: []string{"MIT OR GPL-2.0-or-later AND BSD-3-Clause"},
		},
		{
			// a complete file: the stand-alone License stanzas that DEP-5 requires for each
			// short name are recorded too, next to the expression of the Files stanza
			fixture:  "testdata/copyright/dep5/standalone-stanzas",
			expected: []string{"AGPL-3+", "MIT", "MIT AND AGPL-3.0-or-later"},
		},
		{
			// a License line holding prose rather than a synopsis yields nothing
			fixture:  "testdata/copyright/dep5/prose",
			expected: []string{"GPL-2+"},
		},
	}

	for _, test := range tests {
		t.Run(test.fixture, func(t *testing.T) {
			f, err := os.Open(test.fixture)
			require.NoError(t, err)
			t.Cleanup(func() { require.NoError(t, f.Close()) })

			actual := parseLicensesFromCopyright(f)

			if diff := cmp.Diff(test.expected, actual); diff != "" {
				t.Errorf("unexpected package licenses (-want +got):\n%s", diff)
			}
		})
	}
}

func TestParseLicensesFromCopyright_FormatHeader(t *testing.T) {
	tests := []struct {
		name            string
		content         string
		machineReadable bool
	}{
		{
			name:            "valid http Format header",
			content:         "Format: http://www.debian.org/doc/packaging-manuals/copyright-format/1.0/\n",
			machineReadable: true,
		},
		{
			name:            "valid https Format header",
			content:         "Format: https://www.debian.org/doc/packaging-manuals/copyright-format/1.0/\n",
			machineReadable: true,
		},
		{
			name:            "blank lines before Format header",
			content:         "\n\nFormat: https://www.debian.org/doc/packaging-manuals/copyright-format/1.0/\n",
			machineReadable: true,
		},
		{
			name:            "no Format header",
			content:         "This is the Debian prepackaged version of foo.\n",
			machineReadable: false,
		},
		{
			name:            "Format header is not first non-blank line",
			content:         "Some-Field: value\nFormat: https://www.debian.org/doc/packaging-manuals/copyright-format/1.0/\n",
			machineReadable: false,
		},
		{
			name:            "empty content",
			content:         "",
			machineReadable: false,
		},
		{
			name:            "only blank lines",
			content:         "\n\n\n",
			machineReadable: false,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			actual := parseLicensesFromCopyright(strings.NewReader(test.content))
			// parseLicensesFromCopyright returns nil for non-machine-readable
			// files and a (possibly empty) slice otherwise.
			if test.machineReadable {
				require.NotNil(t, actual)
			} else {
				require.Nil(t, actual)
			}
		})
	}
}

func TestParseLicensesFromCopyrightInline(t *testing.T) {
	// verify that a file with License: fields but no Format header returns nil
	content := `License: GPL-2
License: LGPL-2.1
`
	actual := parseLicensesFromCopyright(strings.NewReader(content))
	if actual != nil {
		t.Errorf("expected nil for non-machine-readable file, got %v", actual)
	}
}

func TestParseLicenseSynopsis(t *testing.T) {
	tests := []struct {
		synopsis string
		expected []string
	}{
		{synopsis: "GPL-2+", expected: []string{"GPL-2+"}},
		{synopsis: " GPL-2+.", expected: []string{"GPL-2+"}},
		{synopsis: "none", expected: nil},
		// a single word is kept as written, even when it is not a DEP-5 short name
		{synopsis: "MIT/X11", expected: []string{"MIT/X11"}},
		{synopsis: "__UNKNOWN__", expected: []string{"__UNKNOWN__"}},
		{synopsis: "", expected: nil},
		{synopsis: "GPL-2+ OR MIT", expected: []string{"GPL-2.0-or-later OR MIT"}},
		{synopsis: "GPL-2+ or Artistic, and REGCOMP", expected: []string{"GPL-2+", "Artistic", "REGCOMP"}},
		{synopsis: "GPL-2+ with Font exception, and MIT", expected: []string{"GPL-2.0-or-later WITH Font-exception-2.0 AND MIT"}},
		{synopsis: "GPL-2+ with OpenSSL exception or MIT", expected: []string{"GPL-2+ with OpenSSL exception", "MIT"}},
		// not a DEP-5 synopsis
		{synopsis: "see below", expected: nil},
		{synopsis: "GPL-2+ or", expected: nil},
		{synopsis: "GPL-2+, MIT", expected: nil},
		{synopsis: "or GPL-2+", expected: nil},
		{synopsis: "GPL-2+ with OpenSSL", expected: nil},
		{synopsis: "GPL-2+ with exception", expected: nil},
		{synopsis: "(GPL-2+ or MIT)", expected: nil},
	}

	for _, test := range tests {
		t.Run(test.synopsis, func(t *testing.T) {
			actual := parseLicenseSynopsis(test.synopsis)
			if diff := cmp.Diff(test.expected, actual); diff != "" {
				t.Errorf("unexpected licenses (-want +got):\n%s", diff)
			}
		})
	}
}

func TestParseLicenseSynopsis_ValidSPDXExpressions(t *testing.T) {
	// every expression built from a synopsis must be accepted by the SPDX parser,
	// otherwise the license would be recorded without an SPDX expression
	for _, synopsis := range []string{
		"MIT and AGPL-3+",
		"GPL-2+ with Font exception",
		"GPL-2+ or Artistic-2.0, and BSD-3-clause",
		"MIT or GPL-2+ and BSD-3-clause",
		"LGPL-2.1+ or GPL-2+, and MIT or BSD-3-clause",
	} {
		t.Run(synopsis, func(t *testing.T) {
			values := parseLicenseSynopsis(synopsis)
			require.Len(t, values, 1)
			expression, err := license.ParseExpression(values[0])
			require.NoError(t, err)
			require.Equal(t, values[0], expression)
		})
	}
}
