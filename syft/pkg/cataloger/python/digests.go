package python

import (
	"cmp"
	"slices"
	"strings"

	"github.com/anchore/syft/syft/file"
)

func parseDigests(rawHashes []string) []file.Digest {
	var digests []file.Digest
	for _, raw := range rawHashes {
		algorithm, value, ok := strings.Cut(raw, ":")
		algorithm = strings.ReplaceAll(strings.ToLower(algorithm), "-", "")
		if !ok || algorithm == "" || value == "" || strings.ContainsAny(algorithm+value, " :\t\r\n") {
			continue
		}
		digests = append(digests, file.Digest{Algorithm: algorithm, Value: value})
	}
	slices.SortFunc(digests, func(a, b file.Digest) int {
		if c := cmp.Compare(a.Algorithm, b.Algorithm); c != 0 {
			return c
		}
		return cmp.Compare(a.Value, b.Value)
	})
	return slices.Compact(digests)
}
