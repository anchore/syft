// Package capabilities provides discovery and tracking of cataloger capabilities.
package capabilities

import (
	"embed"
	"fmt"
	"io/fs"
	"path/filepath"
	"sort"
	"sync"

	"github.com/scylladb/go-set/strset"
	"go.yaml.in/yaml/v3"

	"github.com/anchore/syft/syft/exp/capabilities"
)

//go:generate go run ./generate

//go:embed appconfig.yaml
var appconfigYAML []byte

var catalogerFiles *embed.FS

var loadDocumentOnce = sync.OnceValues(loadDocument)

func RegisterCatalogerFiles(f embed.FS) {
	catalogerFiles = &f
}

// LoadDocument loads and returns the complete document including configs and app-configs.
// The returned document is shared and must not be modified.
func LoadDocument() (*capabilities.Document, error) {
	if catalogerFiles == nil {
		return nil, fmt.Errorf("cataloger files not registered")
	}

	return loadDocumentOnce()
}

func loadDocument() (*capabilities.Document, error) {
	// parse application config
	var appDoc struct {
		Application []capabilities.ApplicationConfigField `yaml:"application"`
	}
	if err := yaml.Unmarshal(appconfigYAML, &appDoc); err != nil {
		return nil, fmt.Errorf("failed to parse appconfig.yaml: %w", err)
	}

	// walk the embedded filesystem to find all cataloger capabilities.yaml files
	var catalogersDoc capabilities.Document
	catalogersDoc.ApplicationConfig = appDoc.Application
	catalogersDoc.Configs = make(map[string]capabilities.CatalogerConfigEntry)

	err := fs.WalkDir(catalogerFiles, ".", func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}

		// skip non-yaml files and directories
		if d.IsDir() || filepath.Ext(path) != ".yaml" || path == "." {
			return nil
		}

		// read the file
		data, err := catalogerFiles.ReadFile(path)
		if err != nil {
			return fmt.Errorf("failed to read %s: %w", path, err)
		}

		// parse the file
		var capDoc struct {
			Configs    map[string]capabilities.CatalogerConfigEntry `yaml:"configs"`
			Catalogers []capabilities.CatalogerEntry                `yaml:"catalogers"`
		}
		if err := yaml.Unmarshal(data, &capDoc); err != nil {
			return fmt.Errorf("failed to parse %s: %w", path, err)
		}

		// merge configs
		for k, v := range capDoc.Configs {
			catalogersDoc.Configs[k] = v
		}

		// merge catalogers
		catalogersDoc.Catalogers = append(catalogersDoc.Catalogers, capDoc.Catalogers...)

		return nil
	})

	if err != nil {
		return nil, fmt.Errorf("failed to walk cataloger capabilities: %w", err)
	}

	// sort catalogers by name for consistency
	sort.Slice(catalogersDoc.Catalogers, func(i, j int) bool {
		return catalogersDoc.Catalogers[i].Name < catalogersDoc.Catalogers[j].Name
	})

	return &catalogersDoc, nil
}

// Packages returns all package cataloger capabilities from the embedded YAML files, sorted by name. Every call returns
// a fresh copy, so callers may modify the result.
func Packages() ([]capabilities.CatalogerEntry, error) {
	doc, err := LoadDocument()
	if err != nil {
		return nil, err
	}
	result := make([]capabilities.CatalogerEntry, 0, len(doc.Catalogers))
	for _, entry := range doc.Catalogers {
		result = append(result, cloneCatalogerEntry(entry))
	}
	return result, nil
}

// PackageByName returns a copy of the capabilities entry for the named package cataloger.
func PackageByName(name string) (capabilities.CatalogerEntry, bool, error) {
	doc, err := LoadDocument()
	if err != nil {
		return capabilities.CatalogerEntry{}, false, err
	}
	for _, entry := range doc.Catalogers {
		if entry.Name == name {
			return cloneCatalogerEntry(entry), true, nil
		}
	}
	return capabilities.CatalogerEntry{}, false, nil
}

// CatalogerInfo represents a cataloger's name and selection tags
type CatalogerInfo struct {
	Name      string
	Selectors []string // tags for cataloger name selection
}

// ExtractCatalogerInfo extracts cataloger names and their selection tags from tasks (or anything else with a name and,
// optionally, selectors). It is generic so that this package doesn't import internal/task, which needs this package
// to describe built-in catalogers.
func ExtractCatalogerInfo[T interface{ Name() string }](tasks []T) []CatalogerInfo {
	var infos []CatalogerInfo

	for _, tsk := range tasks {
		var selectors []string
		name := tsk.Name()

		if s, ok := any(tsk).(interface{ Selectors() []string }); ok {
			set := strset.New(s.Selectors()...)
			set.Remove(name)
			selectors = set.List()
			sort.Strings(selectors)
		}

		infos = append(infos, CatalogerInfo{
			Name:      name,
			Selectors: selectors,
		})
	}

	return infos
}
