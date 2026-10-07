package exp

import (
	"context"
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
	return c.pkgs, nil, nil
}

func TestSelectCatalogerTasksDoesNotConstructCatalogers(t *testing.T) {
	constructed := 0
	catalogerTask := NewCatalogerTaskFactory("custom-cataloger", func() pkg.Cataloger {
		constructed++
		return taskTestCataloger{name: "custom-cataloger"}
	}, WithTags("custom"))

	selected, err := SelectCatalogerTasks(
		[]Task{catalogerTask},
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

func TestCatalogerInfoDescribesCustomCatalogers(t *testing.T) {
	config := syft.DefaultCreateSBOMConfig().
		WithoutCatalogers().
		WithCatalogers(pkgcataloging.NewCatalogerReference(
			taskTestCataloger{name: "custom-cataloger"},
			[]string{"custom"},
		)).
		WithCatalogerSelection(cataloging.NewSelectionRequest().WithDefaults("custom"))

	info, err := CatalogerInfo(config, directorySource)
	require.NoError(t, err)
	require.Len(t, info, 1)
	assert.Equal(t, "custom-cataloger", info[0].Name)
	assert.Equal(t, "custom", info[0].Type)
	assert.Contains(t, info[0].Selectors, "custom")
}

func TestSelectCatalogerTasksIncludesAlwaysEnabledTasks(t *testing.T) {
	persistent := NewCatalogerTaskFactory(
		"persistent-cataloger",
		func() pkg.Cataloger { return taskTestCataloger{name: "persistent-cataloger"} },
		AlwaysEnabled(),
	)
	selectable := NewCatalogerTaskFactory(
		"selected-cataloger",
		func() pkg.Cataloger { return taskTestCataloger{name: "selected-cataloger"} },
		WithTags("selected"),
	)

	selected, err := SelectCatalogerTasks(
		[]Task{persistent, selectable},
		cataloging.NewSelectionRequest().WithDefaults("selected"),
	)
	require.NoError(t, err)
	require.Len(t, selected, 2)
	assert.Equal(t, "selected-cataloger", selected[0].Name())
	assert.Equal(t, "persistent-cataloger", selected[1].Name())
}

func TestTaskCapabilitiesReturnsCopies(t *testing.T) {
	input := Capabilities{
		Selectors: []string{"custom"},
		Capabilities: CapabilitySet{
			{Default: []any{map[string]any{"key": "value"}}},
		},
	}
	catalogerTask := NewCatalogerTaskFactory(
		"custom-cataloger",
		func() pkg.Cataloger { return taskTestCataloger{name: "custom-cataloger"} },
		WithTags("custom"),
		WithCapabilities(input),
	)

	first, ok := catalogerTask.Capabilities()
	require.True(t, ok)
	first.Selectors[0] = "changed"
	first.Capabilities[0].Default.([]any)[0].(map[string]any)["key"] = "changed"

	second, ok := catalogerTask.Capabilities()
	require.True(t, ok)
	assert.Contains(t, second.Selectors, "custom")
	assert.Equal(t, "value", second.Capabilities[0].Default.([]any)[0].(map[string]any)["key"])
	assert.Equal(t, "value", input.Capabilities[0].Default.([]any)[0].(map[string]any)["key"])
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

func TestTaskCatalogAppliesScanPostProcessing(t *testing.T) {
	catalogerTask := NewCatalogerTask(taskTestCataloger{
		name: "custom-cataloger",
		pkgs: []pkg.Package{{Name: "a", Version: "1.0", Type: pkg.NpmPkg}},
	})

	pkgs, _, err := catalogerTask.Catalog(context.Background(), file.NewMockResolverForPaths())
	require.NoError(t, err)
	require.Len(t, pkgs, 1)
	assert.Equal(t, "custom-cataloger", pkgs[0].FoundBy)
	assert.NotEmpty(t, pkgs[0].CPEs)
}
