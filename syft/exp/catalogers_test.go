package exp

import (
	"context"
	"slices"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/anchore/syft/syft"
	"github.com/anchore/syft/syft/artifact"
	"github.com/anchore/syft/syft/cataloging"
	"github.com/anchore/syft/syft/cataloging/pkgcataloging"
	"github.com/anchore/syft/syft/exp/capabilities"
	"github.com/anchore/syft/syft/file"
	"github.com/anchore/syft/syft/pkg"
	"github.com/anchore/syft/syft/source"
)

var (
	imageSource     = source.Description{Metadata: source.ImageMetadata{}}
	directorySource = source.Description{Metadata: source.DirectoryMetadata{}}
)

type taskTestCataloger struct {
	name string
	pkgs []pkg.Package
}

func (c taskTestCataloger) Name() string {
	return c.name
}

func (c taskTestCataloger) Catalog(context.Context, file.Resolver) ([]pkg.Package, []artifact.Relationship, error) {
	// post-processing mutates the returned slice, so hand out a copy each call
	return slices.Clone(c.pkgs), nil, nil
}

func TestSelectedPackageCatalogersDoesNotConstructCatalogers(t *testing.T) {
	constructed := 0
	lazy := LazyPackageCataloger("custom-cataloger", func() pkg.Cataloger {
		constructed++
		return taskTestCataloger{name: "custom-cataloger"}
	}, nil)
	config := syft.DefaultCreateSBOMConfig().
		WithCatalogers(pkgcataloging.NewCatalogerReference(lazy, []string{"custom"})).
		WithCatalogerSelection(cataloging.NewSelectionRequest().WithDefaults("directory", "custom"))

	selected, err := SelectedPackageCatalogers(config, directorySource)
	require.NoError(t, err)
	require.Greater(t, len(selected), 1)

	names, err := ListPackageCatalogers(config, directorySource)
	require.NoError(t, err)
	assert.Contains(t, names, "custom-cataloger")

	_, err = SelectedPackageCatalogerCapabilities(config, directorySource)
	require.NoError(t, err)
	assert.Zero(t, constructed)

	idx := slices.IndexFunc(selected, func(c pkg.Cataloger) bool { return c.Name() == "custom-cataloger" })
	require.NotEqual(t, -1, idx)
	_, _, err = selected[idx].Catalog(context.Background(), file.NewMockResolverForPaths())
	require.NoError(t, err)
	assert.Equal(t, 1, constructed)
}

func TestCatalogerConfigAPIsApplySelection(t *testing.T) {
	config := syft.DefaultCreateSBOMConfig().WithCatalogerSelection(
		cataloging.NewSelectionRequest().
			WithDefaults("all").
			WithSubSelections("python"),
	)

	names, err := ListPackageCatalogers(config, directorySource)
	require.NoError(t, err)
	assert.Contains(t, names, "python-package-cataloger")
	assert.Contains(t, names, "python-installed-package-cataloger")
	assert.NotContains(t, names, "ruby-gemfile-cataloger")

	info, err := SelectedPackageCatalogerCapabilities(config, directorySource)
	require.NoError(t, err)
	require.NotEmpty(t, info)
	for _, catalogerInfo := range info {
		if catalogerInfo.Name == "python-package-cataloger" {
			assert.Contains(t, catalogerInfo.Selectors, "python")
			assert.NotEmpty(t, catalogerInfo.Parsers)
			return
		}
	}
	t.Fatal("python-package-cataloger capability information not found")
}

func TestSelectedPackageCatalogerCapabilitiesOmitsUndescribed(t *testing.T) {
	config := syft.DefaultCreateSBOMConfig().
		WithoutCatalogers().
		WithCatalogers(pkgcataloging.NewCatalogerReference(
			taskTestCataloger{name: "custom-cataloger"},
			[]string{"custom"},
		)).
		WithCatalogerSelection(cataloging.NewSelectionRequest().WithDefaults("custom"))

	names, err := ListPackageCatalogers(config, directorySource)
	require.NoError(t, err)
	assert.Equal(t, []string{"custom-cataloger"}, names)

	info, err := SelectedPackageCatalogerCapabilities(config, directorySource)
	require.NoError(t, err)
	assert.Empty(t, info)
}

func TestSelectedPackageCatalogersIncludesAlwaysEnabled(t *testing.T) {
	config := syft.DefaultCreateSBOMConfig().
		WithoutCatalogers().
		WithCatalogers(
			pkgcataloging.NewAlwaysEnabledCatalogerReference(taskTestCataloger{name: "persistent-cataloger"}),
			pkgcataloging.NewCatalogerReference(taskTestCataloger{name: "selected-cataloger"}, []string{"selected"}),
			pkgcataloging.NewCatalogerReference(taskTestCataloger{name: "unselected-cataloger"}, []string{"other"}),
		).
		WithCatalogerSelection(cataloging.NewSelectionRequest().WithDefaults("selected"))

	selected, err := SelectedPackageCatalogers(config, directorySource)
	require.NoError(t, err)
	require.Len(t, selected, 2)
	assert.Equal(t, "selected-cataloger", selected[0].Name())
	assert.Equal(t, "persistent-cataloger", selected[1].Name())
}

func TestCatalogerReferenceDecidesAlwaysEnabled(t *testing.T) {
	persistentConfig := syft.DefaultCreateSBOMConfig().
		WithoutCatalogers().
		WithCatalogers(
			pkgcataloging.NewAlwaysEnabledCatalogerReference(taskTestCataloger{name: "persistent-cataloger"}),
			pkgcataloging.NewCatalogerReference(taskTestCataloger{name: "selected-cataloger"}, []string{"selected"}),
		).
		WithCatalogerSelection(cataloging.NewSelectionRequest().WithDefaults("selected"))
	selected, err := SelectedPackageCatalogers(persistentConfig, directorySource)
	require.NoError(t, err)
	require.Len(t, selected, 2)
	require.Equal(t, "persistent-cataloger", selected[1].Name())

	// re-added with a plain reference, the cataloger is selectable again
	config := syft.DefaultCreateSBOMConfig().
		WithoutCatalogers().
		WithCatalogers(
			pkgcataloging.NewCatalogerReference(selected[1], []string{"other"}),
			pkgcataloging.NewCatalogerReference(taskTestCataloger{name: "selected-cataloger"}, []string{"selected"}),
		).
		WithCatalogerSelection(cataloging.NewSelectionRequest().WithDefaults("selected"))

	names, err := ListPackageCatalogers(config, directorySource)
	require.NoError(t, err)
	assert.Equal(t, []string{"selected-cataloger"}, names)
}

func TestSelectedPackageCatalogersAppliesScanChecks(t *testing.T) {
	t.Run("nil config lists the defaults", func(t *testing.T) {
		got, err := ListPackageCatalogers(nil, directorySource)
		require.NoError(t, err)
		want, err := ListPackageCatalogers(syft.DefaultCreateSBOMConfig(), directorySource)
		require.NoError(t, err)
		assert.NotEmpty(t, got)
		assert.Equal(t, want, got)
	})

	t.Run("invalid config", func(t *testing.T) {
		config := syft.DefaultCreateSBOMConfig().
			WithArchiveConfig(cataloging.DefaultArchiveSearchConfig().WithMaxDepth(3).WithMaxMemoryBytes(0).WithMaxDiskBytes(0))
		_, err := ListPackageCatalogers(config, directorySource)
		require.ErrorContains(t, err, "invalid configuration")
	})

	t.Run("nothing selected", func(t *testing.T) {
		config := syft.DefaultCreateSBOMConfig().
			WithCatalogerSelection(cataloging.NewSelectionRequest().WithRemovals("package", "file"))
		_, err := ListPackageCatalogers(config, directorySource)
		require.ErrorContains(t, err, "no catalogers selected")
	})
}

func TestListingDoesNotModifyConfigSelection(t *testing.T) {
	// the always-enabled cataloger keeps the selection from being empty once "-default" is applied
	config := syft.DefaultCreateSBOMConfig().
		WithCatalogers(pkgcataloging.NewAlwaysEnabledCatalogerReference(taskTestCataloger{name: "persistent-cataloger"})).
		WithCatalogerSelection(cataloging.NewSelectionRequest().WithExpression("-default", "-java", "-python"))
	want := config.CatalogerSelection
	want.RemoveNamesOrTags = slices.Clone(want.RemoveNamesOrTags)

	_, err := ListPackageCatalogers(config, imageSource)
	require.NoError(t, err)
	_, err = ListPackageCatalogers(config, directorySource)
	require.NoError(t, err)

	assert.Equal(t, want, config.CatalogerSelection)
}

func TestListPackageCatalogersUsesSourceDefaults(t *testing.T) {
	tests := []struct {
		name        string
		selection   cataloging.SelectionRequest
		src         source.Description
		contains    []string
		notContains []string
	}{
		{
			name:        "image defaults",
			src:         imageSource,
			contains:    []string{"python-installed-package-cataloger"},
			notContains: []string{"python-package-cataloger"},
		},
		{
			name:     "directory defaults",
			src:      directorySource,
			contains: []string{"python-installed-package-cataloger", "python-package-cataloger"},
		},
		{
			name:        "removal only keeps the source defaults",
			selection:   cataloging.NewSelectionRequest().WithRemovals("python"),
			src:         directorySource,
			contains:    []string{"ruby-gemfile-cataloger"},
			notContains: []string{"python-installed-package-cataloger", "python-package-cataloger"},
		},
		{
			name:      "file tokens are accepted",
			selection: cataloging.NewSelectionRequest().WithDefaults("directory", "file").WithRemovals("file"),
			src:       directorySource,
			contains:  []string{"python-package-cataloger"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			config := syft.DefaultCreateSBOMConfig().WithCatalogerSelection(tt.selection)

			names, err := ListPackageCatalogers(config, tt.src)
			require.NoError(t, err)
			for _, name := range tt.contains {
				assert.Contains(t, names, name)
			}
			for _, name := range tt.notContains {
				assert.NotContains(t, names, name)
			}
		})
	}
}

type describedTestCataloger struct {
	taskTestCataloger
}

func (describedTestCataloger) Capabilities() (capabilities.CatalogerEntry, bool) {
	return capabilities.CatalogerEntry{Name: "wrong-name", Ecosystem: "acme", Selectors: []string{"wrong-selector"}}, true
}

func TestSelectedPackageCatalogerCapabilitiesIncludesSelfDescribed(t *testing.T) {
	config := syft.DefaultCreateSBOMConfig().
		WithoutCatalogers().
		WithCatalogers(pkgcataloging.NewCatalogerReference(
			describedTestCataloger{taskTestCataloger{name: "custom-cataloger"}},
			[]string{"custom"},
		)).
		WithCatalogerSelection(cataloging.NewSelectionRequest().WithDefaults("custom"))

	info, err := SelectedPackageCatalogerCapabilities(config, directorySource)
	require.NoError(t, err)
	require.Len(t, info, 1)
	// selection decides the name and selectors, whatever the description carries
	assert.Equal(t, "custom-cataloger", info[0].Name)
	assert.Equal(t, []string{"custom", "package"}, info[0].Selectors)
	assert.Equal(t, "acme", info[0].Ecosystem)
}

func TestSelectedPackageCatalogerCapabilitiesDescribesLazyWithEntry(t *testing.T) {
	entry := capabilities.CatalogerEntry{Name: "wrong-name", Ecosystem: "acme", Selectors: []string{"wrong-selector"}, PackageTypes: []string{"acme-pkg"}}
	constructed := 0
	cfg := DefaultLazyPackageCatalogerConfig().WithCapabilities(entry)
	lazy := LazyPackageCataloger("custom-cataloger", func() pkg.Cataloger {
		constructed++
		return taskTestCataloger{name: "custom-cataloger"}
	}, cfg)
	// neither the entry nor the config is shared with the cataloger
	entry.PackageTypes[0] = "changed"
	cfg.WithCapabilities(capabilities.CatalogerEntry{Ecosystem: "changed"})

	config := syft.DefaultCreateSBOMConfig().
		WithoutCatalogers().
		WithCatalogers(pkgcataloging.NewCatalogerReference(lazy, []string{"custom"})).
		WithCatalogerSelection(cataloging.NewSelectionRequest().WithDefaults("custom"))

	info, err := SelectedPackageCatalogerCapabilities(config, directorySource)
	require.NoError(t, err)
	require.Len(t, info, 1)
	assert.Equal(t, "custom-cataloger", info[0].Name)
	assert.Equal(t, []string{"custom", "package"}, info[0].Selectors)
	assert.Equal(t, "acme", info[0].Ecosystem)
	assert.Equal(t, []string{"acme-pkg"}, info[0].PackageTypes)
	assert.Zero(t, constructed)

	// and callers get a copy each time
	info[0].PackageTypes[0] = "changed"
	again, ok := PackageCatalogerCapabilities(lazy)
	require.True(t, ok)
	assert.Equal(t, []string{"acme-pkg"}, again.PackageTypes)
}

func TestPackageCatalogerCapabilities(t *testing.T) {
	builtins, err := SelectedPackageCatalogers(syft.DefaultCreateSBOMConfig(), directorySource)
	require.NoError(t, err)
	idx := slices.IndexFunc(builtins, func(c pkg.Cataloger) bool { return c.Name() == "python-package-cataloger" })
	require.NotEqual(t, -1, idx)

	tests := []struct {
		name          string
		cataloger     pkg.Cataloger
		wantEcosystem string
		wantOK        bool
	}{
		{
			name:          "built-in from capabilities.yaml",
			cataloger:     builtins[idx],
			wantEcosystem: "python",
			wantOK:        true,
		},
		{
			name:          "self-described custom cataloger",
			cataloger:     describedTestCataloger{taskTestCataloger{name: "custom-cataloger"}},
			wantEcosystem: "acme",
			wantOK:        true,
		},
		{
			// only catalogers that came from syft's own factories are described from capabilities.yaml
			name:      "built-in name on a cataloger that doesn't describe itself",
			cataloger: taskTestCataloger{name: "python-package-cataloger"},
		},
		{
			name:      "lazy cataloger without capabilities",
			cataloger: LazyPackageCataloger("python-package-cataloger", func() pkg.Cataloger { return nil }, nil),
		},
		{
			name: "lazy cataloger with capabilities",
			cataloger: LazyPackageCataloger("custom-cataloger", func() pkg.Cataloger { return nil },
				DefaultLazyPackageCatalogerConfig().WithCapabilities(capabilities.CatalogerEntry{Name: "wrong-name", Ecosystem: "acme"})),
			wantEcosystem: "acme",
			wantOK:        true,
		},
		{
			name: "nil cataloger",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			entry, ok := PackageCatalogerCapabilities(tt.cataloger)
			require.Equal(t, tt.wantOK, ok)
			if ok {
				assert.Equal(t, tt.cataloger.Name(), entry.Name)
				assert.Equal(t, tt.wantEcosystem, entry.Ecosystem)
			}
		})
	}
}

func TestCustomCatalogerReusingBuiltinNameIsNotDescribedAsBuiltin(t *testing.T) {
	config := syft.DefaultCreateSBOMConfig().
		WithoutCatalogers().
		WithCatalogers(pkgcataloging.NewCatalogerReference(taskTestCataloger{name: "python-package-cataloger"}, []string{"custom"})).
		WithCatalogerSelection(cataloging.NewSelectionRequest().WithDefaults("custom"))

	names, err := ListPackageCatalogers(config, directorySource)
	require.NoError(t, err)
	assert.Equal(t, []string{"python-package-cataloger"}, names)

	info, err := SelectedPackageCatalogerCapabilities(config, directorySource)
	require.NoError(t, err)
	assert.Empty(t, info)
}
