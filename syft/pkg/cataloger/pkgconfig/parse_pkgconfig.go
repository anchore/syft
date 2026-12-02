package pkgconfig

import (
	"context"
	"fmt"
	"io"
	"strings"

	"github.com/anchore/syft/internal/log"
	"github.com/anchore/syft/syft/artifact"
	"github.com/anchore/syft/syft/file"
	"github.com/anchore/syft/syft/pkg"
	"github.com/anchore/syft/syft/pkg/cataloger/generic"
)

type pkgConfigPackage struct {
	Name        string
	Version     string
	Description string
	URL         string
	Requires    map[string]string
}

func parsePkgConfig(_ context.Context, _ file.Resolver, _ *generic.Environment, reader file.LocationReadCloser) ([]pkg.Package, []artifact.Relationship, error) {
	data, err := io.ReadAll(reader)
	if err != nil {
		return nil, nil, fmt.Errorf("unable to read pkg-config file: %w", err)
	}

	p, err := parsePkgConfigData(data)
	if err != nil {
		log.WithFields("error", err).Trace("unable to parse pkg-config file")
		return nil, nil, fmt.Errorf("unable to parse pkg-config file: %w", err)
	}

	if p.Name == "" {
		log.WithFields("path", reader.FullNestedPath()).Trace("pkg-config file has no package name, skipping")
		return nil, nil, nil
	}

	return []pkg.Package{newPkgConfigPackage(p, reader.WithAnnotation(pkg.EvidenceAnnotationKey, pkg.PrimaryEvidenceAnnotation))}, nil, nil
}

func parsePkgConfigData(data []byte) (pkgConfigPackage, error) {
	fields := make(map[string]string)
	variables := make(map[string]string)

	for _, line := range joinContinuations(string(data)) {
		line = strings.TrimSpace(stripComment(line))
		if line == "" {
			continue
		}
		if key, value, ok := splitField(line); ok {
			if _, exists := fields[key]; !exists {
				fields[key] = value
			}
			continue
		}
		if key, value, ok := splitVariable(line); ok {
			if _, exists := variables[key]; !exists {
				variables[key] = value
			}
		}
	}

	requires := parseRequirements(fields["Requires"])
	for name, constraint := range parseRequirements(fields["Requires.private"]) {
		if _, exists := requires[name]; !exists {
			if requires == nil {
				requires = make(map[string]string)
			}
			requires[name] = constraint
		}
	}

	return pkgConfigPackage{
		Name:        expandVariables(fields["Name"], variables),
		Version:     expandVariables(fields["Version"], variables),
		Description: expandVariables(fields["Description"], variables),
		URL:         expandVariables(fields["URL"], variables),
		Requires:    requires,
	}, nil
}

func joinContinuations(content string) []string {
	var lines []string
	var current strings.Builder
	for _, line := range strings.Split(content, "\n") {
		line = strings.TrimSuffix(line, "\r")
		if strings.HasSuffix(line, "\\") {
			current.WriteString(strings.TrimSuffix(line, "\\"))
			continue
		}
		current.WriteString(line)
		lines = append(lines, current.String())
		current.Reset()
	}
	if current.Len() > 0 {
		lines = append(lines, current.String())
	}
	return lines
}

func stripComment(line string) string {
	for i := 0; i < len(line); i++ {
		if line[i] != '#' {
			continue
		}
		if i == 0 || line[i-1] == ' ' || line[i-1] == '\t' {
			return line[:i]
		}
	}
	return line
}

func splitField(line string) (string, string, bool) {
	colon := strings.Index(line, ":")
	if colon < 0 {
		return "", "", false
	}
	if equals := strings.Index(line, "="); equals >= 0 && equals < colon {
		return "", "", false
	}
	key := strings.TrimSpace(line[:colon])
	value := strings.TrimSpace(line[colon+1:])
	if key == "" || strings.ContainsAny(key, " \t") {
		return "", "", false
	}
	return key, value, true
}

func splitVariable(line string) (string, string, bool) {
	equals := strings.Index(line, "=")
	if equals < 0 {
		return "", "", false
	}
	key := strings.TrimSpace(line[:equals])
	value := strings.TrimSpace(line[equals+1:])
	if key == "" || strings.ContainsAny(key, " \t") {
		return "", "", false
	}
	return key, value, true
}

func expandVariables(value string, variables map[string]string) string {
	var result strings.Builder
	for i := 0; i < len(value); {
		if value[i] != '$' {
			result.WriteByte(value[i])
			i++
			continue
		}
		if i+1 < len(value) && value[i+1] == '{' {
			end := strings.Index(value[i+2:], "}")
			if end < 0 {
				result.WriteByte(value[i])
				i++
				continue
			}
			result.WriteString(variables[value[i+2:i+2+end]])
			i += 2 + end + 1
			continue
		}
		j := i + 1
		for j < len(value) && (value[j] == '_' || value[j] >= '0' && value[j] <= '9' || value[j] >= 'a' && value[j] <= 'z' || value[j] >= 'A' && value[j] <= 'Z') {
			j++
		}
		if j == i+1 {
			result.WriteByte(value[i])
			i++
			continue
		}
		result.WriteString(variables[value[i+1 : j]])
		i = j
	}
	return result.String()
}

func parseRequirements(value string) map[string]string {
	var requires map[string]string
	for _, item := range strings.Split(value, ",") {
		name, constraint := parseRequirement(item)
		if name == "" {
			continue
		}
		if requires == nil {
			requires = make(map[string]string)
		}
		requires[name] = constraint
	}
	return requires
}

func parseRequirement(req string) (name string, constraint string) {
	req = strings.TrimSpace(req)
	if req == "" {
		return "", ""
	}
	parts := strings.SplitN(req, " ", 2)
	name = strings.TrimSpace(parts[0])
	if len(parts) == 2 {
		constraint = strings.TrimSpace(parts[1])
	}
	return name, constraint
}
