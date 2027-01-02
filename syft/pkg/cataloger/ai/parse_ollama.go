package ai

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"path"
	"strings"

	"github.com/opencontainers/go-digest"

	"github.com/anchore/syft/internal"
	"github.com/anchore/syft/syft/artifact"
	"github.com/anchore/syft/syft/file"
	"github.com/anchore/syft/syft/pkg"
	"github.com/anchore/syft/syft/pkg/cataloger/generic"
)

const ollamaModelLayer = "application/vnd.ollama.image.model"

type ollamaManifest struct {
	SchemaVersion int `json:"schemaVersion"`
	Layers        []struct {
		MediaType string `json:"mediaType"`
		Digest    string `json:"digest"`
	} `json:"layers"`
}

func parseOllamaGGUFManifest(ctx context.Context, resolver file.Resolver, env *generic.Environment, reader file.LocationReadCloser) ([]pkg.Package, []artifact.Relationship, error) {
	// The resolver supplies slash-separated paths even for a directory scan on Windows.
	parts := strings.Split(reader.Path(), "/")
	if len(parts) < 5 || parts[len(parts)-5] != "manifests" {
		return nil, nil, nil
	}
	root := strings.Join(parts[:len(parts)-5], "/")
	if root == "" && strings.HasPrefix(reader.Path(), "/") {
		root = "/"
	}
	modelName := strings.Join(parts[len(parts)-4:len(parts)-1], "/")
	tag := parts[len(parts)-1]

	data, err := readBounded(reader, maxModelConfigBlobSize)
	if err != nil {
		return nil, nil, nil // Other tools also use directories named manifests.
	}
	var manifest ollamaManifest
	if err := json.Unmarshal(data, &manifest); err != nil || manifest.SchemaVersion != 2 {
		return nil, nil, nil
	}
	for _, layer := range manifest.Layers {
		if layer.MediaType != ollamaModelLayer {
			continue
		}
		d, err := digest.Parse(layer.Digest)
		if err != nil || d.Algorithm() != digest.SHA256 {
			return nil, nil, fmt.Errorf("invalid Ollama model layer digest")
		}
		blobPath := path.Join(root, "blobs", "sha256-"+d.Encoded())
		locs, err := resolver.FilesByPath(blobPath)
		if err != nil {
			return nil, nil, fmt.Errorf("finding Ollama model blob: %w", err)
		}
		if len(locs) == 0 {
			return nil, nil, fmt.Errorf("Ollama model blob was not found")
		}
		return parseOllamaGGUFBlob(ctx, resolver, env, locs[0], reader.Location, modelName, tag)
	}
	return nil, nil, nil
}

func parseOllamaGGUFBlob(ctx context.Context, resolver file.Resolver, env *generic.Environment, blob, manifest file.Location, name, tag string) ([]pkg.Package, []artifact.Relationship, error) {
	content, err := resolver.FileContentsByLocation(blob)
	if err != nil {
		return nil, nil, fmt.Errorf("reading Ollama model blob: %w", err)
	}
	buffer := bufio.NewReader(content)
	magic, err := buffer.Peek(4)
	if err != nil || string(magic) != "GGUF" {
		internal.CloseAndLogError(content, blob.FullNestedPath())
		if err != nil && err != io.EOF {
			return nil, nil, fmt.Errorf("reading Ollama model header: %w", err)
		}
		return nil, nil, nil
	}
	// parseGGUFModel owns and closes the content reader after it takes over.
	bufferedContent := struct {
		io.Reader
		io.Closer
	}{buffer, content}
	packages, rels, err := parseGGUFModel(ctx, resolver, env, file.NewLocationReadCloser(blob, bufferedContent))
	for i := range packages {
		p := &packages[i]
		p.Name, p.Version = name, tag
		p.Locations.Add(manifest.WithAnnotation(pkg.EvidenceAnnotationKey, pkg.SupportingEvidenceAnnotation))
		p.SetID()
	}
	return packages, rels, err
}
