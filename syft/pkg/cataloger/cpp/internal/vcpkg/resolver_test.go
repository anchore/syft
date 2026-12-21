package vcpkg

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// the vcpkg.json reference allows the description of a feature to be a string
// or an array of strings, poco uses the array form for netssl.
func TestVcpkgUnmarshalFeatureDescription(t *testing.T) {
	tests := []struct {
		name string
		json string
		want vcpkgDescription
	}{
		{
			name: "string",
			json: `{"name":"poco","features":{"netssl":{"description":"NetSSL support"}}}`,
			want: vcpkgDescription{"NetSSL support"},
		},
		{
			name: "array of strings",
			json: `{"name":"poco","features":{"netssl":{"description":["NetSSL support","Uses OpenSSL by default"]}}}`,
			want: vcpkgDescription{"NetSSL support", "Uses OpenSSL by default"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var v Vcpkg
			require.NoError(t, json.Unmarshal([]byte(tt.json), &v))
			require.Contains(t, v.Features, "netssl")
			assert.Equal(t, tt.want, v.Features["netssl"].Description)
		})
	}
}
