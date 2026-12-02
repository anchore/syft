package debian

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/anchore/syft/syft/file"
	"github.com/anchore/syft/syft/pkg/cataloger/generic"
)

func writeArMember(t *testing.T, buf *bytes.Buffer, name string, body []byte) {
	t.Helper()
	require.LessOrEqual(t, len(name), 16, "standard ar member names must fit in 16 bytes")
	hdr := fmt.Sprintf("%-16s%-12d%-6d%-6d%-8o%-10d`\n", name, 0, 0, 0, 0o100644, len(body))
	require.Len(t, hdr, arHeaderSize)
	buf.WriteString(hdr)
	buf.Write(body)
	if len(body)%2 == 1 {
		buf.WriteByte('\n')
	}
}

func makeRawArMemberHeader(t *testing.T, name, mtime, uid, gid, mode, size, trailer string) []byte {
	t.Helper()
	hdr := fmt.Sprintf("%-16s%-12s%-6s%-6s%-8s%-10s%s", name, mtime, uid, gid, mode, size, trailer)
	require.Len(t, hdr, arHeaderSize)
	return []byte(hdr)
}

func TestArReader_ReadsMembersWithOddPaddingAndGNUSlash(t *testing.T) {
	var buf bytes.Buffer
	buf.WriteString(arGlobalHeader)
	writeArMember(t, &buf, "debian-binary/", []byte("2.0\n"))
	writeArMember(t, &buf, "odd.txt", []byte("12345")) // 5 bytes + 1 pad byte
	writeArMember(t, &buf, "control.tar.gz/", []byte("payload"))

	r, err := newArReader(&buf)
	require.NoError(t, err)

	// Skip first member unread to verify skipPending advances cleanly.
	h1, err := r.Next()
	require.NoError(t, err)
	assert.Equal(t, "debian-binary", h1.Name)
	assert.Equal(t, int64(4), h1.Size)
	assert.Equal(t, int64(0o100644), h1.Mode)

	// Read odd-sized member completely to verify padding skip on next header.
	h2, err := r.Next()
	require.NoError(t, err)
	assert.Equal(t, "odd.txt", h2.Name)
	assert.Equal(t, int64(5), h2.Size)
	body2, err := io.ReadAll(io.LimitReader(r, 64))
	require.NoError(t, err)
	assert.Equal(t, []byte("12345"), body2)

	h3, err := r.Next()
	require.NoError(t, err)
	assert.Equal(t, "control.tar.gz", h3.Name)
	body3, err := io.ReadAll(io.LimitReader(r, 64))
	require.NoError(t, err)
	assert.Equal(t, []byte("payload"), body3)

	_, err = r.Next()
	assert.ErrorIs(t, err, io.EOF)
}

func TestArReader_BSDExtendedName(t *testing.T) {
	longName := "very-long-control.tar.zst"
	payload := []byte("hello")
	rawBody := append([]byte(longName+"\x00"), payload...)

	var buf bytes.Buffer
	buf.WriteString(arGlobalHeader)
	writeArMember(t, &buf, fmt.Sprintf("#1/%d", len(longName)+1), rawBody)

	r, err := newArReader(&buf)
	require.NoError(t, err)

	hdr, err := r.Next()
	require.NoError(t, err)
	assert.Equal(t, longName, hdr.Name)
	assert.Equal(t, int64(len(payload)), hdr.Size)

	got, err := io.ReadAll(io.LimitReader(r, 64))
	require.NoError(t, err)
	assert.Equal(t, payload, got)

	_, err = r.Next()
	assert.ErrorIs(t, err, io.EOF)
}

func TestArReader_RejectsMalformedHeadersWithoutPanicking(t *testing.T) {
	tests := []struct {
		name      string
		header    []byte
		body      []byte
		expectErr error
	}{
		{
			name:      "negative member size (GO-2026-6905)",
			header:    makeRawArMemberHeader(t, "control.tar.gz", "0", "0", "0", "100644", "-1", arHeaderTrailer),
			expectErr: errNegativeArSize,
		},
		{
			name:      "large negative member size",
			header:    makeRawArMemberHeader(t, "control.tar.gz", "0", "0", "0", "100644", "-999999", arHeaderTrailer),
			expectErr: errNegativeArSize,
		},
		{
			name:      "non-numeric member size",
			header:    makeRawArMemberHeader(t, "control.tar.gz", "0", "0", "0", "100644", "notanumber", arHeaderTrailer),
			expectErr: errInvalidArHeader,
		},
		{
			name:      "empty member size",
			header:    makeRawArMemberHeader(t, "control.tar.gz", "0", "0", "0", "100644", "", arHeaderTrailer),
			expectErr: errInvalidArHeader,
		},
		{
			name:      "invalid trailer",
			header:    makeRawArMemberHeader(t, "control.tar.gz", "0", "0", "0", "100644", "4", "XX"),
			expectErr: errInvalidArHeader,
		},
		{
			name:      "invalid non-octal mode",
			header:    makeRawArMemberHeader(t, "control.tar.gz", "0", "0", "0", "999", "4", arHeaderTrailer),
			expectErr: errInvalidArHeader,
		},
		{
			name:      "negative mode",
			header:    makeRawArMemberHeader(t, "control.tar.gz", "0", "0", "0", "-7", "4", arHeaderTrailer),
			expectErr: errInvalidArHeader,
		},
		{
			name:      "BSD extended name longer than member size",
			header:    makeRawArMemberHeader(t, "#1/100", "0", "0", "0", "100644", "10", arHeaderTrailer),
			body:      []byte("0123456789"),
			expectErr: errInvalidArHeader,
		},
		{
			name:      "BSD extended name zero length",
			header:    makeRawArMemberHeader(t, "#1/0", "0", "0", "0", "100644", "10", arHeaderTrailer),
			body:      []byte("0123456789"),
			expectErr: errInvalidArHeader,
		},
		{
			name:      "BSD extended name exceeds cap",
			header:    makeRawArMemberHeader(t, "#1/8192", "0", "0", "0", "100644", "8192", arHeaderTrailer),
			expectErr: errInvalidArHeader,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var buf bytes.Buffer
			buf.WriteString(arGlobalHeader)
			buf.Write(tc.header)
			buf.Write(tc.body)

			r, err := newArReader(&buf)
			require.NoError(t, err)

			hdr, err := r.Next()
			assert.Nil(t, hdr)
			require.ErrorIs(t, err, tc.expectErr)

			// Calling Read after a rejected header must not panic and must return io.EOF.
			var scratch [16]byte
			n, readErr := r.Read(scratch[:])
			assert.Equal(t, 0, n)
			assert.ErrorIs(t, readErr, io.EOF)
		})
	}
}

func TestArReader_ShortOrBlankModeDoesNotPanic(t *testing.T) {
	for _, mode := range []string{"", "0", "77", "644", "100644"} {
		t.Run("mode_"+mode, func(t *testing.T) {
			var buf bytes.Buffer
			buf.WriteString(arGlobalHeader)
			buf.Write(makeRawArMemberHeader(t, "debian-binary", "0", "0", "0", mode, "4", arHeaderTrailer))
			buf.WriteString("2.0\n")

			r, err := newArReader(&buf)
			require.NoError(t, err)

			hdr, err := r.Next()
			require.NoError(t, err)
			assert.Equal(t, "debian-binary", hdr.Name)
			assert.Equal(t, int64(4), hdr.Size)
		})
	}
}

func TestArReader_TruncatedMemberReturnsUnexpectedEOF(t *testing.T) {
	var buf bytes.Buffer
	buf.WriteString(arGlobalHeader)
	buf.Write(makeRawArMemberHeader(t, "debian-binary", "0", "0", "0", "100644", "100", arHeaderTrailer))
	buf.WriteString("short")

	r, err := newArReader(&buf)
	require.NoError(t, err)

	_, err = r.Next()
	require.NoError(t, err)

	_, err = io.ReadAll(io.LimitReader(r, 200))
	assert.ErrorIs(t, err, io.ErrUnexpectedEOF)
}

func TestParseDebArchive_RejectsNegativeMemberSize(t *testing.T) {
	var buf bytes.Buffer
	buf.WriteString(arGlobalHeader)
	buf.Write(makeRawArMemberHeader(t, "control.tar.gz", "0", "0", "0", "100644", "-10", arHeaderTrailer))

	loc := file.NewVirtualLocation("/malicious.deb", "/malicious.deb")
	pkgs, _, err := parseDebArchive(context.Background(), nil, &generic.Environment{}, file.LocationReadCloser{
		Location:   loc,
		ReadCloser: io.NopCloser(&buf),
	})

	assert.Empty(t, pkgs)
	require.ErrorIs(t, err, errNegativeArSize)
}

func TestParseDebArchive_RespectsCancelledContext(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	debBytes := buildDebWithMembers(t, []arMember{
		{"debian-binary", []byte("2.0\n")},
	})

	loc := file.NewVirtualLocation("/cancelled.deb", "/cancelled.deb")
	pkgs, _, err := parseDebArchive(ctx, nil, &generic.Environment{}, file.LocationReadCloser{
		Location:   loc,
		ReadCloser: io.NopCloser(bytes.NewReader(debBytes)),
	})

	assert.Empty(t, pkgs)
	require.ErrorIs(t, err, context.Canceled)
}
