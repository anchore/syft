package task

import (
	"context"
	"fmt"
	"slices"
	"sort"
	"strings"
	"sync"

	"github.com/scylladb/go-set/strset"

	internalcaps "github.com/anchore/syft/internal/capabilities"
	"github.com/anchore/syft/internal/log"
	"github.com/anchore/syft/internal/sbomsync"
	"github.com/anchore/syft/syft/artifact"
	"github.com/anchore/syft/syft/cataloging"
	"github.com/anchore/syft/syft/cataloging/pkgcataloging"
	"github.com/anchore/syft/syft/exp/capabilities"
	"github.com/anchore/syft/syft/file"
	"github.com/anchore/syft/syft/pkg"
	// registers the embedded capabilities.yaml files with internal/capabilities, which built-in catalogers are described from
	_ "github.com/anchore/syft/syft/pkg/cataloger"
)

var (
	_ pkg.Cataloger         = (*selectablePackageCataloger)(nil)
	_ capabilities.Provider = (*selectablePackageCataloger)(nil)
	_ pkg.Cataloger         = (*lazyPackageCataloger)(nil)
	_ capabilities.Provider = (*lazyPackageCataloger)(nil)
)

// selectablePackageCataloger decorates a package cataloger with the selection tags and always-enabled flag that
// SelectPackageCatalogers reads, and describes the cataloger's capabilities without constructing it.
type selectablePackageCataloger struct {
	cataloger     pkg.Cataloger
	tags          []string
	alwaysEnabled bool
	// builtin is set only for syft's own catalogers (from the default factories), which are described by their
	// capabilities.yaml entry. Anything else has to describe itself, so a custom cataloger that reuses a built-in name
	// never inherits the built-in's capabilities.
	builtin bool
}

// SelectablePackageCataloger is a decorator that returns the given package cataloger with additional selection tags
// (the cataloger name and the "package" tag are always included). Decorating an already selectable cataloger merges
// the tags rather than nesting decorators.
func SelectablePackageCataloger(c pkg.Cataloger, tags ...string) pkg.Cataloger {
	s := asSelectable(c)
	s.tags = cleanSelectionTags(s.Name(), append(s.tags, tags...))
	return s
}

// builtinPackageCataloger is SelectablePackageCataloger for syft's own catalogers.
func builtinPackageCataloger(c pkg.Cataloger, tags ...string) pkg.Cataloger {
	s := asSelectable(SelectablePackageCataloger(c, tags...))
	s.builtin = true
	return s
}

// AlwaysEnabled is a decorator that returns the given package cataloger with its always-enabled mark set as given.
// Selection can never remove an always-enabled cataloger.
func AlwaysEnabled(c pkg.Cataloger, enabled bool) pkg.Cataloger {
	s := asSelectable(c)
	s.alwaysEnabled = enabled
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
		cp := *s
		cp.tags = slices.Clone(s.tags)
		return &cp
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

// Capabilities returns the inner cataloger's own description if it has one, otherwise the capabilities.yaml entry for
// built-in catalogers. The entry is always reported under this cataloger's name and
// selection tags, since those are what selection actually uses.
func (s *selectablePackageCataloger) Capabilities() (capabilities.CatalogerEntry, bool) {
	var entry capabilities.CatalogerEntry
	var ok bool
	if p, isProvider := s.cataloger.(capabilities.Provider); isProvider {
		entry, ok = p.Capabilities()
	}
	if !ok && s.builtin {
		var err error
		entry, ok, err = internalcaps.PackageByName(s.Name())
		if err != nil {
			log.WithFields("error", err).Warn("unable to load package cataloger capabilities")
		}
	}
	if !ok {
		return capabilities.CatalogerEntry{}, false
	}

	entry.Name = s.Name()
	entry.Selectors = slices.Clone(s.tags)
	return entry, true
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
	// entry, when set, is how the cataloger describes itself without being constructed
	entry *capabilities.CatalogerEntry
	// once, when set, memoizes construct (see constructOnce)
	once func() (pkg.Cataloger, error)
}

// LazyPackageCataloger is a decorator that returns a package cataloger that answers Name without constructing anything
// and only calls the factory when Catalog is called.
func LazyPackageCataloger(name string, factory func() pkg.Cataloger) pkg.Cataloger {
	return &lazyPackageCataloger{name: name, factory: factory}
}

// DescribedLazyPackageCataloger is LazyPackageCataloger that also answers Capabilities, from a copy of the given entry.
func DescribedLazyPackageCataloger(name string, entry capabilities.CatalogerEntry, factory func() pkg.Cataloger) pkg.Cataloger {
	e := internalcaps.CloneCatalogerEntry(entry)
	return &lazyPackageCataloger{name: name, factory: factory, entry: &e}
}

func (l *lazyPackageCataloger) Name() string {
	return l.name
}

// Capabilities returns a copy of the entry the cataloger was created with, reported under its name.
func (l *lazyPackageCataloger) Capabilities() (capabilities.CatalogerEntry, bool) {
	if l.entry == nil {
		return capabilities.CatalogerEntry{}, false
	}
	entry := internalcaps.CloneCatalogerEntry(*l.entry)
	entry.Name = l.name
	return entry, true
}

func (l *lazyPackageCataloger) Catalog(ctx context.Context, resolver file.Resolver) ([]pkg.Package, []artifact.Relationship, error) {
	construct := l.construct
	if l.once != nil {
		construct = l.once
	}
	c, err := construct()
	if err != nil {
		return nil, nil, err
	}
	return c.Catalog(ctx, resolver)
}

func (l *lazyPackageCataloger) construct() (pkg.Cataloger, error) {
	if l.factory == nil {
		return nil, fmt.Errorf("package cataloger %q has no factory", l.name)
	}

	c := l.factory()
	if c == nil {
		return nil, fmt.Errorf("package cataloger %q factory returned a nil cataloger", l.name)
	}

	if c.Name() != l.name {
		// the lazy name drives selection, FoundBy, and the cataloger manifest while the constructed name is what the
		// cataloger itself reports, so a mismatch means the SBOM disagrees with itself about which cataloger found what
		log.WithFields("cataloger", l.name, "constructed", c.Name()).Warn("constructed package cataloger name does not match its configured name")
	}

	return c, nil
}

// constructOnce returns the cataloger with any lazy construction memoized: the factory is called on the first Catalog
// call and later calls reuse that instance (or construction error, or panic). Other catalogers are returned as-is.
func constructOnce(c pkg.Cataloger) pkg.Cataloger {
	switch v := c.(type) {
	case *selectablePackageCataloger:
		cp := asSelectable(v)
		cp.cataloger = constructOnce(v.cataloger)
		return cp
	case *lazyPackageCataloger:
		return &lazyPackageCataloger{name: v.name, factory: v.factory, entry: v.entry, once: sync.OnceValues(v.construct)}
	}
	return c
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
