package task

import (
	"context"
	"fmt"
	"slices"
	"sort"
	"strings"

	"github.com/scylladb/go-set/strset"

	"github.com/anchore/syft/internal/log"
	"github.com/anchore/syft/internal/sbomsync"
	"github.com/anchore/syft/syft/artifact"
	"github.com/anchore/syft/syft/cataloging"
	"github.com/anchore/syft/syft/cataloging/pkgcataloging"
	"github.com/anchore/syft/syft/exp/capabilities"
	"github.com/anchore/syft/syft/file"
	"github.com/anchore/syft/syft/pkg"
)

var (
	_ pkg.Cataloger         = (*selectablePackageCataloger)(nil)
	_ capabilities.Provider = (*selectablePackageCataloger)(nil)
	_ pkg.Cataloger         = (*lazyPackageCataloger)(nil)
)

// selectablePackageCataloger decorates a package cataloger with the selection tags and always-enabled flag that
// SelectPackageCatalogers reads, and describes the cataloger's capabilities without constructing it.
type selectablePackageCataloger struct {
	cataloger     pkg.Cataloger
	tags          []string
	alwaysEnabled bool
}

// SelectablePackageCataloger is a decorator that returns the given package cataloger with additional selection tags
// (the cataloger name and the "package" tag are always included). Decorating an already selectable cataloger merges
// the tags rather than nesting decorators.
func SelectablePackageCataloger(c pkg.Cataloger, tags ...string) pkg.Cataloger {
	s := asSelectable(c)
	s.tags = cleanSelectionTags(s.Name(), append(s.tags, tags...))
	return s
}

// AlwaysEnabled is a decorator that returns the given package cataloger marked so that selection can never remove it.
func AlwaysEnabled(c pkg.Cataloger) pkg.Cataloger {
	s := asSelectable(c)
	s.alwaysEnabled = true
	return s
}

// packageCatalogerTags returns the selection tags for a package cataloger (just the name and "package" tag if it was
// never decorated with SelectablePackageCataloger).
func packageCatalogerTags(c pkg.Cataloger) []string {
	return slices.Clone(asSelectable(c).tags)
}

// isAlwaysEnabled reports whether the package cataloger was decorated with AlwaysEnabled.
func isAlwaysEnabled(c pkg.Cataloger) bool {
	return asSelectable(c).alwaysEnabled
}

func asSelectable(c pkg.Cataloger) *selectablePackageCataloger {
	if s, ok := c.(*selectablePackageCataloger); ok {
		// copy so that decorating never mutates a cataloger someone else holds
		return &selectablePackageCataloger{cataloger: s.cataloger, tags: slices.Clone(s.tags), alwaysEnabled: s.alwaysEnabled}
	}
	s := &selectablePackageCataloger{cataloger: c}
	s.tags = cleanSelectionTags(s.Name(), []string{pkgcataloging.PackageTag})
	return s
}

func (s *selectablePackageCataloger) Name() string {
	if s.cataloger == nil {
		return ""
	}
	return s.cataloger.Name()
}

// Capabilities returns the inner cataloger's own description if it implements capabilities.Provider, otherwise the
// capabilities.yaml entry for this cataloger's name. The entry is always reported under this cataloger's name.
func (s *selectablePackageCataloger) Capabilities() (capabilities.CatalogerEntry, bool) {
	if p, ok := s.cataloger.(capabilities.Provider); ok {
		entry, ok := p.Capabilities()
		if ok {
			entry.Name = s.Name()
		}
		return entry, ok
	}
	if PackageCatalogerCapabilitiesByName == nil {
		return capabilities.CatalogerEntry{}, false
	}
	return PackageCatalogerCapabilitiesByName(s.Name())
}

func (s *selectablePackageCataloger) Catalog(ctx context.Context, resolver file.Resolver) ([]pkg.Package, []artifact.Relationship, error) {
	if s.cataloger == nil {
		return nil, nil, fmt.Errorf("selectable package cataloger has no cataloger")
	}
	return s.cataloger.Catalog(ctx, resolver)
}

// lazyPackageCataloger decorates a package cataloger factory so the cataloger is only constructed when it runs.
type lazyPackageCataloger struct {
	name    string
	factory func() pkg.Cataloger
}

// LazyPackageCataloger is a decorator that returns a package cataloger that answers Name without constructing
// anything and only calls the factory when Catalog is called.
func LazyPackageCataloger(name string, factory func() pkg.Cataloger) pkg.Cataloger {
	return &lazyPackageCataloger{name: name, factory: factory}
}

func (l *lazyPackageCataloger) Name() string {
	return l.name
}

func (l *lazyPackageCataloger) Catalog(ctx context.Context, resolver file.Resolver) ([]pkg.Package, []artifact.Relationship, error) {
	c, err := l.construct()
	if err != nil {
		return nil, nil, err
	}
	return c.Catalog(ctx, resolver)
}

func (l *lazyPackageCataloger) construct() (pkg.Cataloger, error) {
	if l.factory == nil {
		return nil, fmt.Errorf("cataloger task %q has no cataloger factory", l.name)
	}

	c := l.factory()
	if c == nil {
		return nil, fmt.Errorf("cataloger task %q constructed a nil cataloger", l.name)
	}

	if c.Name() != l.name {
		// the lazy name drives selection, FoundBy, and the cataloger manifest while the constructed name is what the
		// cataloger itself reports, so a mismatch means the SBOM disagrees with itself about which cataloger found what
		log.WithFields("task", l.name, "cataloger", c.Name()).Warn("cataloger name does not match its task name")
	}

	return c, nil
}

// SelectPackageCatalogers is the single place package (and file) cataloger selection happens. Package catalogers are
// never constructed here; always-enabled catalogers bypass selection and are appended after the selected ones. The
// file tasks are selected with the same request and returned alongside.
func SelectPackageCatalogers(catalogers []pkg.Cataloger, fileTasks []Task, req cataloging.SelectionRequest) ([]pkg.Cataloger, []Task, *Selection, error) {
	if err := validatePackageCatalogers(catalogers); err != nil {
		return nil, nil, nil, err
	}

	var selectable, persistent []pkg.Cataloger
	byName := make(map[string]pkg.Cataloger, len(catalogers))
	for _, c := range catalogers {
		if isAlwaysEnabled(c) {
			persistent = append(persistent, c)
			continue
		}
		selectable = append(selectable, c)
		byName[c.Name()] = c
	}

	if req.IsEmpty() {
		selection := newSelection()
		selection.Request = req
		return append(selectable, persistent...), fileTasks, &selection, nil
	}

	selectionTasks := make([]Task, 0, len(selectable))
	for _, c := range selectable {
		// selection only looks at names and tags, so a no-op task stands in for the cataloger
		selectionTasks = append(selectionTasks, NewTask(c.Name(), func(context.Context, file.Resolver, sbomsync.Builder) error {
			return nil
		}, packageCatalogerTags(c)...))
	}

	groups, selection, err := SelectInGroups([][]Task{selectionTasks, fileTasks}, req)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("unable to select catalogers: %w", err)
	}

	// map back to catalogers in selection order (names are unique, see validatePackageCatalogers)
	selected := make([]pkg.Cataloger, 0, len(groups[0])+len(persistent))
	for _, t := range groups[0] {
		selected = append(selected, byName[t.Name()])
	}
	return append(selected, persistent...), groups[1], &selection, nil
}

func validatePackageCatalogers(catalogers []pkg.Cataloger) error {
	seen := strset.New()
	duplicates := strset.New()
	for _, c := range catalogers {
		if c == nil || c.Name() == "" {
			return fmt.Errorf("package cataloger without a name")
		}
		name := c.Name()
		if seen.Has(name) {
			duplicates.Add(name)
		}
		seen.Add(name)
	}

	if duplicates.Size() == 0 {
		return nil
	}

	names := duplicates.List()
	sort.Strings(names)
	return fmt.Errorf("duplicate package cataloger names: %s", strings.Join(names, ", "))
}

func cleanSelectionTags(name string, tags []string) []string {
	set := strset.New(tags...)
	set.Remove("")
	set.Remove(name)
	result := set.List()
	sort.Strings(result)
	return result
}
