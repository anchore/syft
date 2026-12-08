package githubactions

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/anchore/syft/syft/file"
)

func TestActionUsagePackageURL(t *testing.T) {
	const hash = "527e78e6d29a9ac306e843cf766afe0604a0b35633f16913d85dd522218e8ca1"
	for _, tt := range []struct{ use, want string }{
		{
			"docker://docker.mirror.hashicorp.services/rhysd/actionlint:latest",
			"pkg:oci/actionlint?repository_url=docker.mirror.hashicorp.services%2Frhysd%2Factionlint&tag=latest",
		},
		{
			"docker://ghcr.io/sethvargo/ratchet:latest@sha256:" + hash,
			"pkg:oci/ratchet@sha256%3A" + hash + "?repository_url=ghcr.io%2Fsethvargo%2Fratchet&tag=latest",
		},
		{
			"docker://alpine@sha256:" + hash,
			"pkg:oci/alpine@sha256%3A" + hash + "?repository_url=docker.io%2Flibrary%2Falpine",
		},
		{"docker://ghcr.io/some-org/some-action@v1", ""},
		{"actions/checkout@v4", "pkg:github/actions/checkout@v4"},
	} {
		t.Run(tt.use, func(t *testing.T) {
			p, err := newPackageFromUsageStatement(tt.use, "", file.NewLocation("action.yml"))
			require.NoError(t, err)
			assert.Equal(t, tt.want, p.PURL)
		})
	}
}
