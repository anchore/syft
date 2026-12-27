package nextcloud

import (
	"context"
	"errors"
	"io"
	"strings"
	"testing"
	"testing/iotest"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/anchore/syft/syft/file"
	"github.com/anchore/syft/syft/pkg"
	"github.com/anchore/syft/syft/pkg/cataloger/internal/pkgtest"
)

func TestAppCataloger(t *testing.T) {
	const path = "custom_apps/calendar/appinfo/info.xml"
	loc := file.NewLocation(path)
	ctx := context.Background()

	pkgtest.NewCatalogTester().
		FromDirectory(t, "testdata").
		WithErrorAssertion(require.NoError).
		ExpectsResolverContentQueries([]string{path}).
		Expects([]pkg.Package{{
			Name:      "calendar",
			Version:   "6.8.0-dev.1",
			PURL:      "pkg:nextcloud-app/calendar@6.8.0-dev.1",
			Type:      pkg.NextcloudAppPkg,
			Language:  pkg.PHP,
			Locations: file.NewLocationSet(loc.WithAnnotation(pkg.EvidenceAnnotationKey, pkg.PrimaryEvidenceAnnotation)),
			Licenses: pkg.NewLicenseSet(
				pkg.NewLicenseFromLocationsWithContext(ctx, "agpl", loc),
				pkg.NewLicenseFromLocationsWithContext(ctx, "MIT", loc),
			),
		}}, nil).
		TestCataloger(t, NewAppCataloger())
}

func TestParseAppInfo(t *testing.T) {
	const deps = "<dependencies><nextcloud min-version=\"30\"/></dependencies>"
	const fields = "<id>mail</id><version>4.0.2</version>"
	for _, tt := range []struct {
		name string
		body string
	}{
		{"ownCloud", fields + "<dependencies><owncloud min-version=\"10\"/></dependencies>"},
		{"no dependencies", fields},
		{"external service", fields + deps + "<external-app><docker-install/></external-app>"},
		{"PHP only", fields + "<dependencies><php min-version=\"8.1\"/></dependencies>"},
		{"no id", "<version>4</version>" + deps},
		{"blank version", "<id>mail</id><version>   </version>" + deps},
		{"nested id", "<navigation><id>other</id></navigation><version>4</version>" + deps},
	} {
		t.Run(tt.name, func(t *testing.T) {
			reader := file.NewLocationReadCloser(file.NewLocation("appinfo/info.xml"), io.NopCloser(strings.NewReader("<info>"+tt.body+"</info>")))
			pkgs, rels, err := parseAppInfo(context.Background(), nil, nil, reader)
			require.NoError(t, err)
			assert.Empty(t, pkgs)
			assert.Empty(t, rels)
		})
	}
}

func TestAppDirectory(t *testing.T) {
	const manifest = "<info><id>mail</id><version>4.0.2</version><dependencies><nextcloud/></dependencies></info>"
	for _, tt := range []struct {
		path string
		want int
	}{
		{"apps/mail/appinfo/info.xml", 1},
		{"apps/mail-old/appinfo/info.xml", 0},
		{"appinfo/info.xml", 1},
		{"/appinfo/info.xml", 1},
	} {
		t.Run(tt.path, func(t *testing.T) {
			reader := file.NewLocationReadCloser(file.NewLocation(tt.path), io.NopCloser(strings.NewReader(manifest)))
			pkgs, _, err := parseAppInfo(context.Background(), nil, nil, reader)
			require.NoError(t, err)
			require.Len(t, pkgs, tt.want)
		})
	}
}

func TestParseAppInfoErrors(t *testing.T) {
	for name, content := range map[string]io.Reader{
		"malformed XML": strings.NewReader("<info><id>mail</id>"),
		"oversized XML": strings.NewReader("<info>" + strings.Repeat(" ", 5*1024*1024) + "</info>"),
		"read error":    iotest.ErrReader(errors.New("read failed")),
	} {
		t.Run(name, func(t *testing.T) {
			reader := file.NewLocationReadCloser(file.NewLocation("appinfo/info.xml"), io.NopCloser(content))
			pkgs, _, err := parseAppInfo(context.Background(), nil, nil, reader)
			require.Error(t, err)
			assert.Empty(t, pkgs)
		})
	}
}
