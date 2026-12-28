package nextcloud

import (
	"context"
	"encoding/xml"
	"fmt"
	"io"
	"path"
	"strings"

	"github.com/anchore/packageurl-go"
	"github.com/anchore/syft/syft/artifact"
	"github.com/anchore/syft/syft/file"
	"github.com/anchore/syft/syft/pkg"
	"github.com/anchore/syft/syft/pkg/cataloger/generic"
)

type appInfo struct {
	XMLName   xml.Name  `xml:"info"`
	ID        string    `xml:"id"`
	Version   string    `xml:"version"`
	Licenses  []string  `xml:"licence"`
	Nextcloud *struct{} `xml:"dependencies>nextcloud"`
	External  *struct{} `xml:"external-app"`
}

func parseAppInfo(ctx context.Context, _ file.Resolver, _ *generic.Environment, reader file.LocationReadCloser) ([]pkg.Package, []artifact.Relationship, error) {
	var info appInfo
	if err := xml.NewDecoder(io.LimitReader(reader, 5*1024*1024)).Decode(&info); err != nil {
		return nil, nil, fmt.Errorf("unable to parse Nextcloud app info: %w", err)
	}

	// ownCloud uses the same file layout. Require an explicit Nextcloud
	// dependency to avoid misidentifying ownCloud apps.
	id, version := strings.TrimSpace(info.ID), strings.TrimSpace(info.Version)
	if info.Nextcloud == nil || id == "" || version == "" {
		return nil, nil, nil
	}
	// ExApps run as separate services and need not be PHP applications.
	if info.External != nil {
		return nil, nil, nil
	}
	// Nextcloud requires the install directory to match the ID. When the
	// app itself is the scan root, the directory name isn't available.
	dir := path.Base(path.Dir(path.Dir(reader.LocalPath())))
	if dir != "." && dir != "/" && dir != id {
		return nil, nil, nil
	}
	for i, license := range info.Licenses {
		info.Licenses[i] = strings.TrimSpace(license)
	}

	// The app store identifies packages by ID, not their localized display name.
	p := pkg.Package{
		Name:      id,
		Version:   version,
		PURL:      packageurl.NewPackageURL(pkg.NextcloudAppPkg.PackageURLType(), "", id, version, nil, "").ToString(),
		Locations: file.NewLocationSet(reader.WithAnnotation(pkg.EvidenceAnnotationKey, pkg.PrimaryEvidenceAnnotation)),
		Language:  pkg.PHP,
		Type:      pkg.NextcloudAppPkg,
		Licenses:  pkg.NewLicenseSet(pkg.NewLicensesFromLocationWithContext(ctx, reader.Location, info.Licenses...)...),
	}
	p.SetID()

	return []pkg.Package{p}, nil, nil
}
