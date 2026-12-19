package vcpkg

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/anchore/syft/syft/pkg"
)

func TestRegistryLocation(t *testing.T) {
	tests := []struct {
		name string
		reg  pkg.VcpkgRegistryEntry
		want string
	}{
		{
			name: "git registry uses repository",
			reg:  pkg.VcpkgRegistryEntry{Kind: pkg.Git, Repository: "https://example.com/registry"},
			want: "https://example.com/registry",
		},
		{
			name: "filesystem registry uses path",
			reg:  pkg.VcpkgRegistryEntry{Kind: pkg.FileSystem, Path: "/opt/registry"},
			want: "/opt/registry",
		},
		{
			name: "builtin registry uses the builtin vcpkg repository",
			reg:  pkg.VcpkgRegistryEntry{Kind: pkg.Builtin},
			want: vcpkgRepo,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			require.Equal(t, tt.want, registryLocation(&tt.reg))
		})
	}
}

func TestDepResolvedBuiltinRegistry(t *testing.T) {
	cfg := &Config{DefaultRegistry: &pkg.VcpkgRegistryEntry{Kind: pkg.Builtin, Baseline: "baseline"}}
	r := NewResolver(context.Background(), cfg, false)

	// FindManifests keys resolved manifests by registryLocation; depResolved must look them up with the same key.
	reg := r.depRegistry("openssl", "baseline")
	r.resolved[ID{registryLocation(reg), reg.Baseline, "openssl", "3.0.0"}] = &ResolvedManifest{}

	resolved, ok := r.depResolved(map[string]any{"name": "openssl", "version>=": "3.0.0"}, "baseline", nil)
	require.True(t, ok)
	require.NotNil(t, resolved)
}

func TestDepResolvedOverrideVersion(t *testing.T) {
	r := NewResolver(context.Background(), nil, false)
	overrides := []vcpkgOverrideEntry{{Name: "zlib", Version: "1.3.1"}}

	// FindManifests keys the manifest by the overridden version; depResolved must apply the same override.
	reg := r.depRegistry("zlib", "baseline")
	r.resolved[ID{registryLocation(reg), reg.Baseline, "zlib", "1.3.1"}] = &ResolvedManifest{}

	resolved, ok := r.depResolved(map[string]any{"name": "zlib", "version>=": "1.2.13"}, "baseline", overrides)
	require.True(t, ok)
	require.NotNil(t, resolved)
}
