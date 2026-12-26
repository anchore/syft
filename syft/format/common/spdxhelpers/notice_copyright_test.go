package spdxhelpers

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/anchore/syft/syft/format/internal/spdxutil/helpers"
	"github.com/anchore/syft/syft/pkg"
)

func Test_packageCopyrightText(t *testing.T) {
	fallback := helpers.NOASSERTION
	require.Equal(t, fallback, packageCopyrightText(pkg.Package{}, fallback))
	require.Equal(t, "Copyright (c) Example", packageCopyrightText(pkg.Package{
		NoticeFilesystem: &pkg.NoticeFilesystemMetadata{CopyrightText: "Copyright (c) Example"},
	}, fallback))
}
