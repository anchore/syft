package exp

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/anchore/syft/internal/task"
	"github.com/anchore/syft/internal/testutils"
	"github.com/anchore/syft/syft"
	"github.com/anchore/syft/syft/artifact"
	"github.com/anchore/syft/syft/cataloging"
	"github.com/anchore/syft/syft/cataloging/pkgcataloging"
	"github.com/anchore/syft/syft/exp/capabilities"
	"github.com/anchore/syft/syft/file"
	"github.com/anchore/syft/syft/pkg"
	"github.com/anchore/syft/syft/source/directorysource"
)

// markerCataloger reports a package for every marker.txt it can see.
type markerCataloger struct{}

func (markerCataloger) Name() string { return "marker-cataloger" }

func (markerCataloger) Catalog(_ context.Context, resolver file.Resolver) ([]pkg.Package, []artifact.Relationship, error) {
	locations, err := resolver.FilesByGlob("**/marker.txt")
	if err != nil {
		return nil, nil, err
	}
	var pkgs []pkg.Package
	for _, loc := range locations {
		p := pkg.Package{Name: "marker", Version: "1.0.0", Type: pkg.BinaryPkg, Locations: file.NewLocationSet(loc)}
		p.SetID()
		pkgs = append(pkgs, p)
	}
	return pkgs, nil, nil
}

func TestScanConstructsLazyCatalogerOncePerScan(t *testing.T) {
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "marker.txt"), []byte("root"), 0o644))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "app.zip"), testutils.Zip(t, map[string]string{"marker.txt": "nested"}), 0o644))

	var constructed atomic.Int32
	// described through its config, so nothing has to wrap it (a wrapper would hide it from construct-once)
	lazy := LazyPackageCataloger("marker-cataloger", func() pkg.Cataloger {
		constructed.Add(1)
		return markerCataloger{}
	}, DefaultLazyPackageCatalogerConfig().WithCapabilities(capabilities.CatalogerEntry{Ecosystem: "marker"}))
	config := syft.DefaultCreateSBOMConfig().
		WithCatalogers(pkgcataloging.NewCatalogerReference(lazy, []string{"marker"})).
		WithCatalogerSelection(cataloging.NewSelectionRequest().WithDefaults("python", "marker")).
		WithArchiveConfig(cataloging.DefaultArchiveSearchConfig().WithMaxDepth(3))

	src, err := directorysource.NewFromPath(dir)
	require.NoError(t, err)
	t.Cleanup(func() { _ = src.Close() })

	s, err := syft.CreateSBOM(context.Background(), src, config)
	require.NoError(t, err)

	var found []string
	for p := range s.Artifacts.Packages.Enumerate(pkg.BinaryPkg) {
		for _, loc := range p.Locations.ToSlice() {
			found = append(found, loc.FullNestedPath())
		}
	}
	assert.ElementsMatch(t, []string{"marker.txt", "app.zip!/marker.txt"}, found, "the cataloger runs at the root and inside the archive")
	assert.Equal(t, int32(1), constructed.Load())

	// construction is per scan: another scan with the same config builds its own
	_, err = syft.CreateSBOM(context.Background(), src, config)
	require.NoError(t, err)
	assert.Equal(t, int32(2), constructed.Load())

	t.Run("listing matches the package catalogers the scan used", func(t *testing.T) {
		names, err := ListPackageCatalogers(config, src.Describe())
		require.NoError(t, err)

		notPackage := map[string]bool{task.ArchiveCatalogerTaskName: true}
		for _, f := range task.DefaultFileTaskFactories() {
			notPackage[f.Name()] = true
		}
		raw, err := json.Marshal(s.Descriptor.Configuration)
		require.NoError(t, err)
		var trail struct {
			Catalogers struct {
				Used []string `json:"used"`
			} `json:"catalogers"`
		}
		require.NoError(t, json.Unmarshal(raw, &trail))
		require.Contains(t, trail.Catalogers.Used, task.ArchiveCatalogerTaskName)

		var used []string
		for _, name := range trail.Catalogers.Used {
			if !notPackage[name] {
				used = append(used, name)
			}
		}
		assert.ElementsMatch(t, used, names)
	})
}
