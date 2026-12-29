package cyclonedxxml

import (
	"bytes"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/anchore/syft/syft/pkg"
	"github.com/anchore/syft/syft/sbom"
	"github.com/anchore/syft/syft/source"
)

func TestEncode_noticeFilesystemCopyright_xml(t *testing.T) {
	p := pkg.Package{
		Name:    "notice-example",
		Version: "1.0.0",
		NoticeFilesystem: &pkg.NoticeFilesystemMetadata{
			CopyrightText: "Copyright (c) Example Authors",
		},
	}
	p.SetID()

	s := sbom.SBOM{
		Artifacts: sbom.Artifacts{Packages: pkg.NewCollection(p)},
		Source:    source.Description{Name: "notice-copyright-test"},
		Descriptor: sbom.Descriptor{
			Name:    "syft",
			Version: "test",
		},
	}

	enc, err := NewFormatEncoderWithConfig(DefaultEncoderConfig())
	require.NoError(t, err)

	var buf bytes.Buffer
	require.NoError(t, enc.Encode(&buf, s))

	out := buf.String()
	require.Contains(t, out, "<copyright>Copyright (c) Example Authors</copyright>")
	require.False(t, strings.Contains(out, "noticeFilesystem"))
}