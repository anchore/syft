package helpers

import (
	"testing"

	"github.com/CycloneDX/cyclonedx-go"
	"github.com/stretchr/testify/assert"

	"github.com/anchore/syft/syft/file"
	"github.com/anchore/syft/syft/pkg"
)

func TestEncodeComponentPythonHashes(t *testing.T) {
	digests := []file.Digest{{Algorithm: "sha256", Value: "abc"}, {Algorithm: "SHA-512", Value: "def"}, {Algorithm: "unknown", Value: "ignored"}, {Algorithm: "sha256"}}
	tests := []struct {
		name     string
		metadata any
	}{
		{"uv", pkg.PythonUvLockEntry{Digests: digests}},
		{"poetry", pkg.PythonPoetryLockEntry{Digests: digests}},
		{"pdm", pkg.PythonPdmLockEntry{Digests: digests}},
		{"pipfile", pkg.PythonPipfileLockEntry{Digests: digests}},
		{"requirements", pkg.PythonRequirementsEntry{Digests: digests}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := EncodeComponent(pkg.Package{Name: "example", Metadata: tt.metadata}, "", file.LocationSorter(nil))
			assert.Equal(t, &[]cyclonedx.Hash{{Algorithm: cyclonedx.HashAlgoSHA256, Value: "abc"}, {Algorithm: cyclonedx.HashAlgoSHA512, Value: "def"}}, c.Hashes)
		})
	}
}

func TestEncodeComponentWithoutPythonHashes(t *testing.T) {
	for _, metadata := range []any{
		nil, pkg.PythonUvLockEntry{}, pkg.PythonPoetryLockEntry{}, pkg.PythonPdmLockEntry{}, pkg.PythonPipfileLockEntry{}, pkg.PythonRequirementsEntry{},
		pkg.PythonUvLockEntry{Digests: []file.Digest{{Algorithm: "unsupported", Value: "abc"}}},
		pkg.PythonPackage{Files: []pkg.PythonFileRecord{{Digest: &pkg.PythonFileDigest{Algorithm: "sha256", Value: "file-only"}}}},
	} {
		c := EncodeComponent(pkg.Package{Name: "example", Metadata: metadata}, "", file.LocationSorter(nil))
		assert.Nil(t, c.Hashes)
	}
}
