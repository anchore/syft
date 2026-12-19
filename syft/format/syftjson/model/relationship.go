package model

import (
	"encoding/json"
	"reflect"

	"github.com/anchore/syft/internal/log"
	"github.com/anchore/syft/internal/relationshipmetadata"
	"github.com/anchore/syft/syft/artifact"
)

// Relationship represents a directed relationship between two artifacts in the SBOM, such as package-contains-file or package-depends-on-package.
type Relationship struct {
	// Parent is the ID of the parent artifact in this relationship.
	Parent string `json:"parent"`

	// Child is the ID of the child artifact in this relationship.
	Child string `json:"child"`

	// Type is the relationship type (e.g., "contains", "dependency-of", "ancestor-of").
	Type string `json:"type"`

	// Metadata contains additional relationship-specific metadata. Its shape is determined by the relationship type.
	Metadata any `json:"metadata,omitempty"`
}

// UnmarshalJSON decodes the relationship, decoding the metadata into the payload type registered for the
// relationship type. Metadata of a relationship type without a registered payload is kept as generic JSON values.
func (r *Relationship) UnmarshalJSON(b []byte) error {
	var unpacker struct {
		Parent   string          `json:"parent"`
		Child    string          `json:"child"`
		Type     string          `json:"type"`
		Metadata json.RawMessage `json:"metadata,omitempty"`
	}
	if err := json.Unmarshal(b, &unpacker); err != nil {
		return err
	}

	r.Parent = unpacker.Parent
	r.Child = unpacker.Child
	r.Type = unpacker.Type
	r.Metadata = nil

	if len(unpacker.Metadata) == 0 || string(unpacker.Metadata) == "null" {
		return nil
	}

	if typ := relationshipmetadata.ReflectTypeFor(artifact.RelationshipType(unpacker.Type)); typ != nil {
		val := reflect.New(typ)
		if err := json.Unmarshal(unpacker.Metadata, val.Interface()); err == nil {
			r.Metadata = val.Elem().Interface()
			return nil
		}
		log.WithFields("type", unpacker.Type).Debug("relationship metadata does not match its registered payload, keeping it untyped")
	}

	var generic any
	if err := json.Unmarshal(unpacker.Metadata, &generic); err != nil {
		return err
	}
	r.Metadata = generic
	return nil
}
