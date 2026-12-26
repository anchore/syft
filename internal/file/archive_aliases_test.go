package file

import (
	"context"
	"testing"

	"github.com/mholt/archives"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestHandleCompoundArchiveAliases(t *testing.T) {
	tests := []struct {
		name     string
		input    string
		expected string
	}{
		{
			name:     "tgz to tar.gz",
			input:    "/path/to/archive.tgz",
			expected: "/path/to/archive.tar.gz",
		},
		{
			name:     "tbz2 to tar.bz2",
			input:    "/path/to/archive.tbz2",
			expected: "/path/to/archive.tar.bz2",
		},
		{
			name:     "txz to tar.xz",
			input:    "/path/to/archive.txz",
			expected: "/path/to/archive.tar.xz",
		},
		{
			name:     "tlz to tar.lz",
			input:    "/path/to/archive.tlz",
			expected: "/path/to/archive.tar.lz",
		},
		{
			name:     "tzst to tar.zst",
			input:    "/path/to/archive.tzst",
			expected: "/path/to/archive.tar.zst",
		},
		{
			name:     "standard tar.gz unchanged",
			input:    "/path/to/archive.tar.gz",
			expected: "/path/to/archive.tar.gz",
		},
		{
			name:     "zip unchanged",
			input:    "/path/to/archive.zip",
			expected: "/path/to/archive.zip",
		},
		{
			name:     "no extension unchanged",
			input:    "/path/to/archive",
			expected: "/path/to/archive",
		},
		{
			name:     "case sensitive - TGZ not matched",
			input:    "/path/to/archive.TGZ",
			expected: "/path/to/archive.TGZ",
		},
		{
			name:     "just filename with tgz",
			input:    "archive.tgz",
			expected: "archive.tar.gz",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := handleCompoundArchiveAliases(tt.input)
			assert.Equal(t, tt.expected, result)
		})
	}
}

func TestIdentifyArchive_ByNameRequiresSuffix(t *testing.T) {
	tests := []struct {
		name      string
		path      string
		wantMatch bool
		wantExt   string
	}{
		{
			name:      "json with .tar.gz in filename is not an archive",
			path:      "sample.tar.gz_hashed.json",
			wantMatch: false,
		},
		{
			name:      "bin with .tar.gz in filename is not an archive",
			path:      "syft.tar.gz.bin",
			wantMatch: false,
		},
		{
			name:      "json with .zip in filename is not an archive",
			path:      "report.zip.json",
			wantMatch: false,
		},
		{
			name:      "json with .tar in filename is not an archive",
			path:      "manifest.tar.json",
			wantMatch: false,
		},
		{
			name:      "actual .tar.gz file matches",
			path:      "archive.tar.gz",
			wantMatch: true,
			wantExt:   ".tar.gz",
		},
		{
			name:      "actual .tgz alias matches",
			path:      "archive.tgz",
			wantMatch: true,
			wantExt:   ".tar.gz",
		},
		{
			name:      "uppercase .TAR.GZ matches",
			path:      "archive.TAR.GZ",
			wantMatch: true,
			wantExt:   ".tar.gz",
		},
		{
			name:      "actual .zip file matches",
			path:      "archive.zip",
			wantMatch: true,
			wantExt:   ".zip",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			format, _, err := IdentifyArchive(context.Background(), tt.path, nil)
			if tt.wantMatch {
				require.NoError(t, err)
				require.NotNil(t, format)
				assert.Equal(t, tt.wantExt, format.Extension())
			} else {
				assert.ErrorIs(t, err, archives.NoMatch)
				assert.Nil(t, format)
			}
		})
	}
}
