package dotnet

import (
	"bytes"
	"debug/pe"
	"encoding/binary"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/anchore/syft/syft/pkg/cataloger/internal/pkgtest"
)

// singleFileHost returns a minimal PE without a CLR header, carrying the bundle marker and, if given, a bundled deps.json.
func singleFileHost(t *testing.T, depsJSON string) []byte {
	t.Helper()

	const peOffset = 64
	signature, err := hex.DecodeString("8b1202b96a612038727b930214d7a03213f5b9e6efae3318ee3b2dce24b36aae")
	require.NoError(t, err)

	buf := new(bytes.Buffer)
	write := func(v any) {
		require.NoError(t, binary.Write(buf, binary.LittleEndian, v))
	}

	dosHeader := [peOffset]byte{0: 'M', 1: 'Z', 60: peOffset}
	write(dosHeader)
	write([]byte("PE\x00\x00"))
	write(pe.FileHeader{})
	write(pe.OptionalHeader32{Magic: 0x10B})

	if depsJSON == "" {
		write(int64(0)) // the placeholder of a host that was not published as a single file
		write(signature)
		return buf.Bytes()
	}

	bundleOffset := int64(buf.Len() + 8 + len(signature))
	write(bundleOffset)
	write(signature)

	write([]uint32{6, 0, 1}) // major version, minor version, number of files
	write(uint8(0))          // empty bundle ID
	// deps.json offset (right after this 53 byte header) and size, no runtimeconfig.json, no flags
	write([]int64{bundleOffset + 53, int64(len(depsJSON)), 0, 0, 0})
	write([]byte(depsJSON))
	return buf.Bytes()
}

func TestDepsBinaryCataloger_nativeHost(t *testing.T) {
	depsJSON, err := os.ReadFile("testdata/deps-with-referenceassembly/MyApp.deps.json")
	require.NoError(t, err)

	tests := []struct {
		name     string
		depsJSON string
		want     []string
	}{
		{
			name:     "single-file bundle",
			depsJSON: string(depsJSON),
			want:     []string{"MyApp @ 1.0.0 (MyApp.exe)", "Newtonsoft.Json @ 13.0.3 (MyApp.exe)"},
		},
		{
			name: "no bundle",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			require.NoError(t, os.WriteFile(filepath.Join(dir, "MyApp.exe"), singleFileHost(t, tt.depsJSON), 0o600))

			pkgtest.NewCatalogTester().
				FromDirectory(t, dir).
				ExpectsPackageStrings(tt.want).
				TestCataloger(t, NewDotnetDepsBinaryCataloger(DefaultCatalogerConfig()))
		})
	}
}
