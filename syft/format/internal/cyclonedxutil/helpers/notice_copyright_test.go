package helpers

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/anchore/syft/syft/pkg"
)

func TestEncodeComponent_noticeCopyright(t *testing.T) {
	p := pkg.Package{
		Name:    "example",
		Version: "1.0.0",
		NoticeFilesystem: &pkg.NoticeFilesystemMetadata{
			CopyrightText: "Copyright (c) Example Co.",
		},
	}
	c := EncodeComponent(p, "", nil)
	require.Equal(t, "Copyright (c) Example Co.", c.Copyright)
}
