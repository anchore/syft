package ai

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/anchore/syft/internal/tmpdir"
	"github.com/anchore/syft/syft/internal/fileresolver"
	"github.com/anchore/syft/syft/pkg"
)

func TestGGUFCatalogerLocalOllama(t *testing.T) {
	modelDigest := strings.Repeat("a", 64)
	manifest := func(digest string) []byte {
		return fmt.Appendf(nil, `{"schemaVersion":2,"layers":[{"mediaType":"application/vnd.ollama.image.template","digest":"sha256:%s"},{"mediaType":%q,"digest":%q}]}`, strings.Repeat("b", 64), ollamaModelLayer, digest)
	}
	model := newTestGGUFBuilder().
		withStringKV("general.architecture", "llama").
		withStringKV("general.name", "name-in-model-header").build()

	tests := []struct {
		name             string
		store            string
		manifests        map[string][]byte
		model            []byte
		expectedVersions []string
		expectedError    string
	}{
		{name: "model store at scan root", manifests: map[string][]byte{"latest": manifest("sha256:" + modelDigest)}, model: model, expectedVersions: []string{"latest"}},
		{name: "multiple tags in nested store", store: "opt/ollama/models", manifests: map[string][]byte{"latest": manifest("sha256:" + modelDigest), "q4": manifest("sha256:" + modelDigest)}, model: model, expectedVersions: []string{"latest", "q4"}},
		{name: "missing referenced model", manifests: map[string][]byte{"latest": manifest("sha256:" + modelDigest)}, expectedError: "Ollama model blob was not found"},
		{name: "invalid layer digest", manifests: map[string][]byte{"latest": manifest("sha256:not-a-digest")}, expectedError: "invalid Ollama model layer digest"},
		{name: "non-GGUF layer and unrelated manifest", manifests: map[string][]byte{"latest": manifest("sha256:" + modelDigest), "other": []byte(`{"schemaVersion":2}`)}, model: []byte("not a model")},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			manifestDir := filepath.Join(dir, tc.store, "manifests", "registry.ollama.ai", "library", "example")
			require.NoError(t, os.MkdirAll(manifestDir, 0o700))
			for tag, data := range tc.manifests {
				require.NoError(t, os.WriteFile(filepath.Join(manifestDir, tag), data, 0o600))
			}
			if tc.model != nil {
				blobDir := filepath.Join(dir, tc.store, "blobs")
				require.NoError(t, os.MkdirAll(blobDir, 0o700))
				require.NoError(t, os.WriteFile(filepath.Join(blobDir, "sha256-"+modelDigest), tc.model, 0o600))
			}
			resolver, err := fileresolver.NewFromDirectory(dir, dir)
			require.NoError(t, err)
			ctx := tmpdir.WithValue(t.Context(), tmpdir.FromPath(t.TempDir()))
			packages, relationships, err := NewGGUFCataloger().Catalog(ctx, resolver)
			if tc.expectedError != "" {
				require.ErrorContains(t, err, tc.expectedError)
				return
			}
			require.NoError(t, err)
			require.Empty(t, relationships)
			var versions []string
			for _, p := range packages {
				require.Equal(t, "registry.ollama.ai/library/example", p.Name)
				require.Equal(t, pkg.ModelPkg, p.Type)
				require.Equal(t, "llama", p.Metadata.(pkg.GGUFFileHeader).Architecture)
				require.Len(t, p.Locations.ToSlice(), 2)
				versions = append(versions, p.Version)
			}
			require.ElementsMatch(t, tc.expectedVersions, versions)
		})
	}
}
