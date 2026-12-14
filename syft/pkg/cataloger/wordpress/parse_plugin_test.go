package wordpress

import (
	"context"
	"io"
	"os"
	"strings"
	"testing"
	"testing/iotest"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/anchore/syft/syft/file"
	"github.com/anchore/syft/syft/pkg"
	"github.com/anchore/syft/syft/pkg/cataloger/internal/pkgtest"
)

func TestParseWordpressPluginFiles(t *testing.T) {
	fixture := "testdata/glob-paths/wp-content/plugins/akismet/akismet.php"
	locations := file.NewLocationSet(file.NewLocation(fixture))
	ctx := context.TODO()
	var expectedPkg = pkg.Package{
		Name:      "akismet",
		Version:   "5.3",
		Locations: locations,
		Type:      pkg.WordpressPluginPkg,
		Licenses: pkg.NewLicenseSet(
			pkg.NewLicenseFromLocationsWithContext(ctx, "GPLv2"),
		),
		Language: pkg.PHP,
		Metadata: pkg.WordpressPluginEntry{
			PluginInstallDirectory: "akismet",
			Author:                 "Automattic - Anti-spam Team",
			AuthorURI:              "https://automattic.com/wordpress-plugins/",
		},
	}

	pkgtest.TestFileParser(t, fixture, parseWordpressPluginFiles, []pkg.Package{expectedPkg}, nil)
}

func Test_extractFields(t *testing.T) {
	tests := []struct {
		name string
		in   string
		want map[string]any
	}{
		{
			name: "carriage returns are stripped",
			in:   "Plugin Name: WP Migration\r\nVersion: 5.3\r\nLicense: GPLv3\r\nAuthor: MonsterInsights\r\nAuthor URI: https://servmask.com/\r\n",
			want: map[string]any{
				"name":       "WP Migration",
				"version":    "5.3",
				"license":    "GPLv3",
				"author":     "MonsterInsights",
				"author_uri": "https://servmask.com/",
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, extractFields(tt.in))
		})
	}
}

func TestParseWordpressPluginFiles_shortReads(t *testing.T) {
	// a reader that returns one byte per Read must still yield the full header
	fixture := "testdata/glob-paths/wp-content/plugins/akismet/akismet.php"
	f, err := os.Open(fixture)
	require.NoError(t, err)
	t.Cleanup(func() { _ = f.Close() })
	reader := file.NewLocationReadCloser(file.NewLocation(fixture), io.NopCloser(iotest.OneByteReader(f)))

	pkgs, _, err := parseWordpressPluginFiles(context.Background(), nil, nil, reader)
	require.NoError(t, err)
	require.Len(t, pkgs, 1)
	assert.Equal(t, "akismet", pkgs[0].Name)
	assert.Equal(t, "5.3", pkgs[0].Version)
}

func TestParseWordpressPluginFiles_slugVsDisplayHeader(t *testing.T) {
	tests := []struct {
		name         string
		locationPath string
		content      string
		wantName     string
	}{
		{
			name:         "prefers install directory slug over display header",
			locationPath: "wp-content/plugins/invoicing/invoicing.php",
			content:      "<?php\n/*\nPlugin Name: GetPaid\nVersion: 2.8.10\nLicense: GPLv2\n*/\n",
			wantName:     "invoicing",
		},
		{
			name:         "falls back to display header for single-file plugin directly in plugins dir",
			locationPath: "wp-content/plugins/hello.php",
			content:      "<?php\n/*\nPlugin Name: Hello Dolly\nVersion: 1.7.2\nLicense: GPLv2\n*/\n",
			wantName:     "Hello Dolly",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			reader := file.NewLocationReadCloser(
				file.NewLocation(tt.locationPath),
				io.NopCloser(strings.NewReader(tt.content)),
			)
			pkgs, _, err := parseWordpressPluginFiles(context.Background(), nil, nil, reader)
			require.NoError(t, err)
			require.Len(t, pkgs, 1)
			assert.Equal(t, tt.wantName, pkgs[0].Name)
		})
	}
}
