package gentoo

import (
	"context"
	"fmt"
	"io"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/anchore/syft/syft/file"
	"github.com/anchore/syft/syft/pkg"
)

// image paths must keep forward slashes on every host. Using filepath.Dir on the CONTENTS location
// breaks the LICENSE and SIZE lookups on windows, since the resolver matches posix paths exactly.
func Test_parsePortageContents_usesPosixImagePaths(t *testing.T) {
	const pkgDir = "/var/db/pkg/app-containers/skopeo-1.5.1"
	contentsByPath := map[string]string{
		pkgDir + "/CONTENTS": "obj /usr/bin/skopeo 376c02bd3b22804df8fdfdc895e7dbfb 1649284374\n",
		pkgDir + "/LICENSE":  "Apache-2.0 MIT\n",
		pkgDir + "/SIZE":     "27937835\n",
	}

	tests := []struct {
		name       string
		dbLocation file.Location
	}{
		{
			name:       "image path",
			dbLocation: file.NewLocation(pkgDir + "/CONTENTS"),
		},
		{
			// within an archive the real path is the archive, so the package dir must come from LocalPath
			name: "within an archive",
			dbLocation: file.NewLocationFromCoordinates(file.Coordinates{
				RealPath: "/rootfs.tar",
				FullPath: "/rootfs.tar" + file.ArchivePathSeparator + strings.TrimPrefix(pkgDir, "/") + "/CONTENTS",
			}),
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			resolver := newPortageMetadataResolver(contentsByPath)
			reader := file.NewLocationReadCloser(test.dbLocation, io.NopCloser(strings.NewReader(contentsByPath[pkgDir+"/CONTENTS"])))

			pkgs, _, err := parsePortageContents(context.Background(), resolver, nil, reader)
			require.NoError(t, err)
			require.Len(t, pkgs, 1)

			m, ok := pkgs[0].Metadata.(pkg.PortageEntry)
			require.True(t, ok, "expected portage metadata, got %T", pkgs[0].Metadata)
			require.Equal(t, 27937835, m.InstalledSize)
			require.Equal(t, "Apache-2.0 MIT", m.Licenses)
			require.Contains(t, pkgs[0].Locations.ToSlice(), file.NewLocation(pkgDir+"/LICENSE").WithAnnotation(pkg.EvidenceAnnotationKey, pkg.SupportingEvidenceAnnotation))
			require.Contains(t, pkgs[0].Locations.ToSlice(), file.NewLocation(pkgDir+"/SIZE").WithAnnotation(pkg.EvidenceAnnotationKey, pkg.SupportingEvidenceAnnotation))
		})
	}
}

type portageMetadataResolver struct {
	*file.MockResolver
	contentsByPath map[string]string
}

var _ file.Resolver = (*portageMetadataResolver)(nil)

func (r *portageMetadataResolver) FileContentsByLocation(location file.Location) (io.ReadCloser, error) {
	contents, exists := r.contentsByPath[location.RealPath]
	if !exists {
		return nil, fmt.Errorf("no contents for path: %s", location.RealPath)
	}
	return io.NopCloser(strings.NewReader(contents)), nil
}

func newPortageMetadataResolver(contentsByPath map[string]string) *portageMetadataResolver {
	paths := make([]string, 0, len(contentsByPath))
	for p := range contentsByPath {
		paths = append(paths, p)
	}
	return &portageMetadataResolver{
		MockResolver:   file.NewMockResolverForPaths(paths...),
		contentsByPath: contentsByPath,
	}
}
