package internal

import (
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/opencontainers/go-digest"

	intFile "github.com/anchore/syft/internal/file"
	"github.com/anchore/syft/internal/mimetype"
	"github.com/anchore/syft/syft/file"
	"github.com/anchore/syft/syft/pkg"
	"github.com/anchore/syft/syft/sbom"
	"github.com/anchore/syft/syft/source"
)

// ModelSHA256 returns the digest of a single weight file. A metadata hash or
// the checksum of one shard cannot identify a whole model.
func ModelSHA256(p pkg.Package, s *sbom.SBOM) string {
	// The SBOM cataloger replaces the original locations with the document
	// that described the model. Its digest cannot identify the weights.
	if p.Type != pkg.ModelPkg || p.FoundBy == "sbom-cataloger" {
		return ""
	}

	var mediaType string
	switch m := p.Metadata.(type) {
	case pkg.GGUFFileHeader:
		if _, split := m.RemainingKeyValues["split.count"]; split || len(m.Parts) > 0 {
			return ""
		}
		mediaType = "application/vnd.docker.ai.gguf.v3"
	case pkg.SafeTensorsModelInfo:
		if m.ShardCount > 1 || len(m.Parts) > 0 {
			return ""
		}
		mediaType = "application/vnd.docker.ai.safetensors"
	default:
		return ""
	}

	switch model := s.Source.Metadata.(type) {
	case source.OCIModelMetadata:
		return modelLayerSHA256(p.Locations, model.Layers, mediaType)
	case *source.OCIModelMetadata:
		if model == nil {
			return ""
		}
		return modelLayerSHA256(p.Locations, model.Layers, mediaType)
	}
	coords, ok := singleWeightFile(p.Locations)
	if !ok {
		return ""
	}
	digests := s.Artifacts.FileDigests[coords]
	// Source file digests are available even when file cataloging is disabled.
	if src, ok := s.Source.Metadata.(source.FileMetadata); ok && !mimetype.IsArchive(src.MIMEType) &&
		coords == file.NewCoordinates("/"+filepath.Base(src.Path), "") {
		digests = slices.Concat(digests, src.Digests)
	}
	return uniqueSHA256(digests)
}

// ShardCount counts the files seen, which may be only one part of a split model.
var shardName = regexp.MustCompile(`(?i)-[0-9]+-of-([0-9]+)\.(gguf|safetensors)$`)

func singleWeightFile(locations file.LocationSet) (file.Coordinates, bool) {
	var weights file.Coordinates
	for _, loc := range locations.ToUnorderedSlice() {
		if loc.Annotations[pkg.EvidenceAnnotationKey] != pkg.PrimaryEvidenceAnnotation {
			continue
		}
		if weights.RealPath != "" || loc.RealPath == "" || loc.LocalPath() == "/" {
			return file.Coordinates{}, false
		}
		if match := shardName.FindStringSubmatch(loc.LocalPath()); match != nil && strings.TrimLeft(match[1], "0") != "1" {
			return file.Coordinates{}, false
		}
		weights = loc.Coordinates
	}
	return weights, weights.RealPath != ""
}

func uniqueSHA256(digests []file.Digest) string {
	var sha string
	for _, d := range digests {
		if intFile.CleanDigestAlgorithmName(d.Algorithm) != "sha256" {
			continue
		}
		if digest.SHA256.Validate(d.Value) != nil || (sha != "" && sha != d.Value) {
			return ""
		}
		sha = d.Value
	}
	return sha
}

// The OCI model resolver fetches only the header. Use the registry's weight
// descriptor, never the digest of that prefix, the manifest or a config blob.
func modelLayerSHA256(locations file.LocationSet, layers []source.LayerMetadata, mediaType string) string {
	var id string
	for _, layer := range layers {
		if layer.MediaType != mediaType {
			continue
		}
		if id != "" || layer.Digest == "" {
			return ""
		}
		id = layer.Digest
	}
	value, ok := strings.CutPrefix(id, "sha256:")
	if !ok || digest.SHA256.Validate(value) != nil {
		return ""
	}
	for _, loc := range locations.ToUnorderedSlice() {
		if loc.FileSystemID == id && loc.Annotations[pkg.EvidenceAnnotationKey] == pkg.PrimaryEvidenceAnnotation {
			return value
		}
	}
	return ""
}
