// Package relationshipmetadata is the registry of typed relationship payloads (artifact.Relationship.Data).
package relationshipmetadata

import (
	"reflect"
	"sort"

	"github.com/anchore/syft/syft/artifact"
)

var payloads = map[artifact.RelationshipType]any{
	artifact.EvidentByRelationship:              artifact.EvidentByMetadata{},
	artifact.AttestedByRelationship:             artifact.AttestedByMetadata{},
	artifact.OwnershipByFileOverlapRelationship: artifact.FileOwnershipOverlapMetadata{},
}

// AllTypes returns every relationship payload type.
func AllTypes() []any {
	keys := make([]string, 0, len(payloads))
	for k := range payloads {
		keys = append(keys, string(k))
	}
	sort.Strings(keys)

	out := make([]any, 0, len(keys))
	for _, k := range keys {
		out = append(out, payloads[artifact.RelationshipType(k)])
	}
	return out
}

// ReflectTypeFor returns the payload type of the given relationship type, or nil if the relationship type carries
// no typed payload.
func ReflectTypeFor(ty artifact.RelationshipType) reflect.Type {
	v, ok := payloads[ty]
	if !ok {
		return nil
	}
	return reflect.TypeOf(v)
}
