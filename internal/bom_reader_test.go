package internal

import (
	"bytes"
	"io"
	"testing"
	"testing/iotest"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestNewBOMStrippingReader(t *testing.T) {
	utf16le := func(s string) []byte {
		out := []byte{0xff, 0xfe}
		for _, r := range s {
			out = append(out, byte(r), byte(r>>8))
		}
		return out
	}
	utf16be := func(s string) []byte {
		out := []byte{0xfe, 0xff}
		for _, r := range s {
			out = append(out, byte(r>>8), byte(r))
		}
		return out
	}

	tests := []struct {
		name  string
		input []byte
		want  string
	}{
		{
			name:  "no BOM is passed through",
			input: []byte("flask==2.0.0\nrequests==2.0.0\n"),
			want:  "flask==2.0.0\nrequests==2.0.0\n",
		},
		{
			name:  "UTF-8 BOM is dropped",
			input: append([]byte{0xef, 0xbb, 0xbf}, "flask==2.0.0\n"...),
			want:  "flask==2.0.0\n",
		},
		{
			name:  "UTF-16LE with BOM is transcoded",
			input: utf16le("flask==2.0.0\r\nrequests==2.0.0\r\n"),
			want:  "flask==2.0.0\r\nrequests==2.0.0\r\n",
		},
		{
			name:  "UTF-16BE with BOM is transcoded",
			input: utf16be("flask==2.0.0\r\nrequests==2.0.0\r\n"),
			want:  "flask==2.0.0\r\nrequests==2.0.0\r\n",
		},
		{
			name:  "UTF-16LE with BOM keeps non-ASCII characters",
			input: utf16le("café ☃"),
			want:  "café ☃",
		},
		{
			name:  "empty input",
			input: []byte{},
			want:  "",
		},
		{
			name:  "input shorter than a BOM",
			input: []byte("ab"),
			want:  "ab",
		},
		{
			name:  "three bytes that are not a BOM",
			input: []byte("abc"),
			want:  "abc",
		},
		{
			name:  "UTF-8 BOM only",
			input: []byte{0xef, 0xbb, 0xbf},
			want:  "",
		},
		{
			name:  "UTF-16LE BOM only",
			input: []byte{0xff, 0xfe},
			want:  "",
		},
		{
			name:  "UTF-16BE BOM only",
			input: []byte{0xfe, 0xff},
			want:  "",
		},
		{
			name:  "a BOM that is not at the start is left alone",
			input: []byte("a\xef\xbb\xbfb"),
			want:  "a\xef\xbb\xbfb",
		},
		{
			name:  "bytes that are not valid UTF-8 are not rewritten when there is no BOM",
			input: []byte("caf\xe9 \xff\xfe"),
			want:  "caf\xe9 \xff\xfe",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := io.ReadAll(NewBOMStrippingReader(bytes.NewReader(tt.input)))
			require.NoError(t, err)
			assert.Equal(t, tt.want, string(got))
		})
	}
}

// the BOM may arrive split across reads (a slow or chunked source), which must not change the result
func TestNewBOMStrippingReader_OneByteAtATime(t *testing.T) {
	input := append([]byte{0xef, 0xbb, 0xbf}, "flask==2.0.0\n"...)
	got, err := io.ReadAll(NewBOMStrippingReader(iotest.OneByteReader(bytes.NewReader(input))))
	require.NoError(t, err)
	assert.Equal(t, "flask==2.0.0\n", string(got))

	input = []byte{0xff, 0xfe, 'a', 0x00, 'b', 0x00}
	got, err = io.ReadAll(NewBOMStrippingReader(iotest.OneByteReader(bytes.NewReader(input))))
	require.NoError(t, err)
	assert.Equal(t, "ab", string(got))
}
