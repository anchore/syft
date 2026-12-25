package python

import (
	"context"
	"io"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/anchore/syft/syft/file"
	"github.com/anchore/syft/syft/pkg"
	"github.com/anchore/syft/syft/pkg/cataloger/generic"
)

func TestParseDigests(t *testing.T) {
	assert.Nil(t, parseDigests(nil))
	assert.Nil(t, parseDigests([]string{"", "sha256", ":abc", "sha256:", "sha256:a:b", "sha256:a b", "-:abc"}))
	assert.Equal(t, []file.Digest{
		{Algorithm: "sha256", Value: "a"},
		{Algorithm: "sha256", Value: "b"},
		{Algorithm: "sha512", Value: "c"},
	}, parseDigests([]string{"SHA-512:c", "sha256:b", "sha-256:a", "SHA256:b"}))
}

func assertParserDigests(t *testing.T, parser generic.Parser, contents string) pkg.Package {
	t.Helper()
	packages, _, err := parser(context.Background(), nil, nil, file.LocationReadCloser{
		Location: file.NewLocation("lockfile"), ReadCloser: io.NopCloser(strings.NewReader(contents)),
	})
	require.NoError(t, err)
	require.Len(t, packages, 1)
	var digests []file.Digest
	switch m := packages[0].Metadata.(type) {
	case pkg.PythonUvLockEntry:
		digests = m.Digests
	case pkg.PythonPoetryLockEntry:
		digests = m.Digests
	case pkg.PythonPdmLockEntry:
		digests = m.Digests
	case pkg.PythonPipfileLockEntry:
		digests = m.Digests
	case pkg.PythonRequirementsEntry:
		digests = m.Digests
	default:
		t.Fatalf("unexpected metadata: %T", m)
	}
	assert.Equal(t, []file.Digest{{Algorithm: "sha256", Value: "a"}, {Algorithm: "sha256", Value: "b"}, {Algorithm: "sha512", Value: "c"}}, digests)
	return packages[0]
}
