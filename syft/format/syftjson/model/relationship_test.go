package model

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/anchore/syft/syft/artifact"
)

func TestRelationship_UnmarshalJSON(t *testing.T) {
	tests := []struct {
		name  string
		input string
		want  Relationship
	}{
		{
			name:  "evident-by decodes as its typed payload",
			input: `{"parent":"p","child":"c","type":"evident-by","metadata":{"kind":"primary"}}`,
			want:  Relationship{Parent: "p", Child: "c", Type: "evident-by", Metadata: artifact.EvidentByMetadata{Kind: "primary"}},
		},
		{
			name: "attested-by decodes as its typed payload",
			input: `{"parent":"p","child":"c","type":"attested-by","metadata":{
				"artifactDigest":{"algorithm":"sha256","value":"abc"},
				"observations":[
					{"source":"path","pkgMgr":"pip","location":"/site-packages/attrs-26.1.0.dist-info/METADATA"},
					{"source":"network","pkgMgr":"pip","artifact":true,"location":"https://example.com/attrs.whl","digests":[{"algorithm":"sha256","value":"abc"}]}
				]}}`,
			want: Relationship{Parent: "p", Child: "c", Type: "attested-by", Metadata: artifact.AttestedByMetadata{
				ArtifactDigest: &artifact.AttestationDigest{Algorithm: "sha256", Value: "abc"},
				Observations: []artifact.AttestationObservation{
					{Source: "path", PkgMgr: "pip", Location: "/site-packages/attrs-26.1.0.dist-info/METADATA"},
					{Source: "network", PkgMgr: "pip", Artifact: true, Location: "https://example.com/attrs.whl", Digests: []artifact.AttestationDigest{{Algorithm: "sha256", Value: "abc"}}},
				},
			}},
		},
		{
			name:  "ownership-by-file-overlap decodes as its typed payload",
			input: `{"parent":"p","child":"c","type":"ownership-by-file-overlap","metadata":{"files":["/a"]}}`,
			want:  Relationship{Parent: "p", Child: "c", Type: "ownership-by-file-overlap", Metadata: artifact.FileOwnershipOverlapMetadata{Files: []string{"/a"}}},
		},
		{
			name:  "an unknown relationship type keeps its metadata untyped",
			input: `{"parent":"p","child":"c","type":"made-up","metadata":{"some":"value"}}`,
			want:  Relationship{Parent: "p", Child: "c", Type: "made-up", Metadata: map[string]any{"some": "value"}},
		},
		{
			name:  "metadata not matching the registered payload is kept untyped",
			input: `{"parent":"p","child":"c","type":"evident-by","metadata":{"kind":3}}`,
			want:  Relationship{Parent: "p", Child: "c", Type: "evident-by", Metadata: map[string]any{"kind": float64(3)}},
		},
		{
			name:  "no metadata",
			input: `{"parent":"p","child":"c","type":"contains"}`,
			want:  Relationship{Parent: "p", Child: "c", Type: "contains"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var got Relationship
			require.NoError(t, json.Unmarshal([]byte(tt.input), &got))
			assert.Equal(t, tt.want, got)
		})
	}
}
