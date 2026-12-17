package task

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/anchore/syft/syft/artifact"
	"github.com/anchore/syft/syft/cataloging"
	"github.com/anchore/syft/syft/file"
	"github.com/anchore/syft/syft/pkg"
)

type catalogerTaskTestCataloger struct {
	name string
}

func (c catalogerTaskTestCataloger) Name() string {
	return c.name
}

func (c catalogerTaskTestCataloger) Catalog(context.Context, file.Resolver) ([]pkg.Package, []artifact.Relationship, error) {
	return nil, nil, nil
}

func lazyTestCataloger(name string, tags ...string) pkg.Cataloger {
	return SelectablePackageCataloger(LazyPackageCataloger(name, func() pkg.Cataloger {
		return catalogerTaskTestCataloger{name: name}
	}), tags...)
}

func TestSelectPackageCatalogersDoesNotConstructCatalogers(t *testing.T) {
	constructed := 0
	cataloger := SelectablePackageCataloger(LazyPackageCataloger("custom-cataloger", func() pkg.Cataloger {
		constructed++
		return catalogerTaskTestCataloger{name: "custom-cataloger"}
	}), "custom")

	selected, _, _, err := SelectPackageCatalogers(
		[]pkg.Cataloger{cataloger},
		nil,
		cataloging.NewSelectionRequest().WithDefaults("custom"),
	)
	require.NoError(t, err)
	require.Len(t, selected, 1)
	assert.Zero(t, constructed)

	_, _, err = catalogPackages(context.Background(), DefaultCatalogingFactoryConfig(), nil, selected[0])
	require.NoError(t, err)
	assert.Equal(t, 1, constructed)
}

func TestSelectPackageCatalogersIncludesAlwaysEnabled(t *testing.T) {
	persistent := AlwaysEnabled(lazyTestCataloger("persistent-cataloger"), true)
	selectable := lazyTestCataloger("selected-cataloger", "selected")

	selected, _, _, err := SelectPackageCatalogers(
		[]pkg.Cataloger{persistent, selectable},
		nil,
		cataloging.NewSelectionRequest().WithDefaults("selected"),
	)
	require.NoError(t, err)
	require.Len(t, selected, 2)
	assert.Equal(t, "selected-cataloger", selected[0].Name())
	assert.Equal(t, "persistent-cataloger", selected[1].Name())
}

func TestSelectablePackageCatalogerMergesInsteadOfNesting(t *testing.T) {
	base := catalogerTaskTestCataloger{name: "c"}
	first := SelectablePackageCataloger(base, "a")
	second := AlwaysEnabled(SelectablePackageCataloger(first, "b"), true)

	assert.Equal(t, []string{"a", "package"}, packageCatalogerTags(first))
	assert.Equal(t, []string{"a", "b", "package"}, packageCatalogerTags(second))
	assert.False(t, isAlwaysEnabled(first))
	assert.True(t, isAlwaysEnabled(second))
	assert.Equal(t, base, second.(*selectablePackageCataloger).cataloger)

	// undecorated catalogers still get the default tags
	assert.Equal(t, []string{"package"}, packageCatalogerTags(base))
}

func TestValidatePackageCatalogers(t *testing.T) {
	tests := []struct {
		name       string
		catalogers []pkg.Cataloger
		wantErr    string
	}{
		{
			name:       "valid",
			catalogers: []pkg.Cataloger{LazyPackageCataloger("one", nil), LazyPackageCataloger("two", nil)},
		},
		{
			name:       "empty name",
			catalogers: []pkg.Cataloger{LazyPackageCataloger("", nil)},
			wantErr:    "package cataloger without a name",
		},
		{
			name:       "nil cataloger",
			catalogers: []pkg.Cataloger{SelectablePackageCataloger(nil)},
			wantErr:    "package cataloger without a name",
		},
		{
			name:       "duplicate name",
			catalogers: []pkg.Cataloger{LazyPackageCataloger("duplicate", nil), LazyPackageCataloger("duplicate", nil)},
			wantErr:    "duplicate package cataloger names: duplicate",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			err := validatePackageCatalogers(test.catalogers)
			if test.wantErr == "" {
				require.NoError(t, err)
				return
			}
			require.EqualError(t, err, test.wantErr)
		})
	}
}
