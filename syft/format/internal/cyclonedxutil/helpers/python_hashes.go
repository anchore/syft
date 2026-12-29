package helpers

import (
	"strings"

	"github.com/CycloneDX/cyclonedx-go"

	"github.com/anchore/syft/syft/file"
	"github.com/anchore/syft/syft/pkg"
)

var cycloneDXValidHash = map[string]cyclonedx.HashAlgorithm{
	"sha1":       cyclonedx.HashAlgoSHA1,
	"md5":        cyclonedx.HashAlgoMD5,
	"sha256":     cyclonedx.HashAlgoSHA256,
	"sha384":     cyclonedx.HashAlgoSHA384,
	"sha512":     cyclonedx.HashAlgoSHA512,
	"blake2b256": cyclonedx.HashAlgoBlake2b_256,
	"blake2b384": cyclonedx.HashAlgoBlake2b_384,
	"blake2b512": cyclonedx.HashAlgoBlake2b_512,
	"blake3":     cyclonedx.HashAlgoBlake3,
}

func encodePythonHashes(metadata any) *[]cyclonedx.Hash {
	var digests []file.Digest
	switch m := metadata.(type) {
	case pkg.PythonUvLockEntry:
		digests = m.Digests
	case pkg.PythonPoetryLockEntry:
		digests = m.Digests
	case pkg.PythonPdmLockEntry:
		digests = m.Digests
	case pkg.PythonPipfileLockEntry:
		digests = m.Digests
	case pkg.PythonRequirementsEntry:
		digests = m.Digests
	}
	var hashes []cyclonedx.Hash
	for _, digest := range digests {
		algorithm, ok := cycloneDXValidHash[strings.ReplaceAll(strings.ToLower(digest.Algorithm), "-", "")]
		if !ok || digest.Value == "" {
			continue
		}
		hashes = append(hashes, cyclonedx.Hash{Algorithm: algorithm, Value: digest.Value})
	}
	if len(hashes) == 0 {
		return nil
	}
	return &hashes
}
