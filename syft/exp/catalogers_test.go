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

func TestSelectPackageCatalogersDoesNotConstructCatalogers(t *testing.T) {
	constructed := 0
	cataloger := SelectablePackageCataloger(LazyPackageCataloger("custom-cataloger", func() pkg.Cataloger {
		constructed++
		return taskTestCataloger{name: "custom-cataloger"}
	}), "custom")

	selected, err := SelectPackageCatalogers(
		[]pkg.Cataloger{cataloger},
		cataloging.NewSelectionRequest().WithDefaults("custom"),
	)
	require.NoError(t, err)
	require.Len(t, selected, 1)
	assert.Zero(t, constructed)

	_, _, err = selected[0].Catalog(context.Background(), nil)
	require.NoError(t, err)
	assert.Equal(t, 1, constructed)
}

func TestCatalogerConfigAPIsApplySelection(t *testing.T) {
	config := syft.DefaultCreateSBOMConfig().WithCatalogerSelection(
		cataloging.NewSelectionRequest().
			WithDefaults("all").
			WithSubSelections("python"),
	)

	names, err := ListCatalogers(config, directorySource)
	require.NoError(t, err)
	assert.Contains(t, names, "python-package-cataloger")
	assert.Contains(t, names, "python-installed-package-cataloger")
	assert.NotContains(t, names, "ruby-gemfile-cataloger")

	info, err := CatalogerInfo(config, directorySource)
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

func TestCatalogerInfoOmitsCatalogersWithoutCapabilities(t *testing.T) {
	config := syft.DefaultCreateSBOMConfig().
		WithoutCatalogers().
		WithCatalogers(pkgcataloging.NewCatalogerReference(
			taskTestCataloger{name: "custom-cataloger"},
			[]string{"custom"},
		)).
		WithCatalogerSelection(cataloging.NewSelectionRequest().WithDefaults("custom"))

	names, err := ListCatalogers(config, directorySource)
	require.NoError(t, err)
	assert.Equal(t, []string{"custom-cataloger"}, names)

	info, err := CatalogerInfo(config, directorySource)
	require.NoError(t, err)
	assert.Empty(t, info)
}

func TestSelectPackageCatalogersIncludesAlwaysEnabled(t *testing.T) {
	persistent := AlwaysEnabled(taskTestCataloger{name: "persistent-cataloger"})
	selectable := SelectablePackageCataloger(taskTestCataloger{name: "selected-cataloger"}, "selected")

	selected, err := SelectPackageCatalogers(
		[]pkg.Cataloger{persistent, selectable},
		cataloging.NewSelectionRequest().WithDefaults("selected"),
	)
	require.NoError(t, err)
	require.Len(t, selected, 2)
	assert.Equal(t, "selected-cataloger", selected[0].Name())
	assert.Equal(t, "persistent-cataloger", selected[1].Name())
}

func TestListCatalogersUsesSourceDefaults(t *testing.T) {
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

			names, err := ListCatalogers(config, tt.src)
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

func TestCatalogPackagesUsesConfig(t *testing.T) {
	cataloger := taskTestCataloger{
		name: "custom-cataloger",
		pkgs: []pkg.Package{{Name: "a", Version: "1.0", Type: pkg.NpmPkg}},
	}

	tests := []struct {
		name     string
		config   *syft.CreateSBOMConfig
		wantCPEs bool
	}{
		{
			name:     "defaults generate CPEs",
			config:   syft.DefaultCreateSBOMConfig(),
			wantCPEs: true,
		},
		{
			name:   "config disables CPE generation",
			config: syft.DefaultCreateSBOMConfig().WithDataGenerationConfig(cataloging.DataGenerationConfig{GenerateCPEs: false}),
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			pkgs, _, err := CatalogPackages(context.Background(), tt.config, file.NewMockResolverForPaths(), cataloger)
			require.NoError(t, err)
			require.Len(t, pkgs, 1)
			assert.Equal(t, "custom-cataloger", pkgs[0].FoundBy)
			assert.Equal(t, tt.wantCPEs, len(pkgs[0].CPEs) > 0)
		})
	}
}

func TestCatalogPackagesRequiresConfig(t *testing.T) {
	_, _, err := CatalogPackages(context.Background(), nil, nil, taskTestCataloger{name: "custom-cataloger"})
	require.ErrorContains(t, err, "config is nil")
}
