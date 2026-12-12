package noticeenrichment

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/anchore/syft/syft/file"
	"github.com/anchore/syft/syft/pkg"
)

func Test_enrichmentCheckoutDirs_includesPackageName(t *testing.T) {
	p := pkg.Package{Name: "swift-concurrency-extras"}
	p.Locations = file.NewLocationSet(file.NewLocation("/textual/Package.resolved"))
	dirs := enrichmentCheckoutDirs(p)
	require.Contains(t, dirs, "swift-concurrency-extras")
	require.Contains(t, dirs, "checkouts/swift-concurrency-extras")
}

func Test_checkoutRootFromLocalPath(t *testing.T) {
	tests := []struct {
		path    string
		wantDir string
		wantSeg string
	}{
		{"SourcePackages/checkouts/textual/foo.swift", "SourcePackages/checkouts/textual", "textual"},
		{"/abs/SourcePackages/checkouts/swift-syntax/LICENSE", "abs/SourcePackages/checkouts/swift-syntax", "swift-syntax"},
		{"no/swiftpm/here", "", ""},
	}
	for _, tt := range tests {
		t.Run(tt.path, func(t *testing.T) {
			dir, seg := checkoutRootFromLocalPath(tt.path)
			require.Equal(t, tt.wantDir, dir)
			require.Equal(t, tt.wantSeg, seg)
		})
	}
}
