package internal

import (
	"io"

	"golang.org/x/text/encoding"
	"golang.org/x/text/encoding/unicode"
	"golang.org/x/text/transform"
)

// NewBOMStrippingReader returns a reader that yields the content of r as UTF-8, honoring a leading byte order mark:
// a UTF-8 BOM is dropped, and UTF-16 (LE or BE) content that starts with a BOM is transcoded to UTF-8. This matters
// for manifests written by Windows tools (Notepad, Visual Studio, `Set-Content -Encoding UTF8`, and Windows
// PowerShell 5.1 redirection, which writes UTF-16LE), which package managers accept but line scanners and
// json.Decoder do not.
//
// Input that does not start with a BOM is passed through byte for byte, including any bytes that are not valid UTF-8.
func NewBOMStrippingReader(r io.Reader) io.Reader {
	return transform.NewReader(r, unicode.BOMOverride(encoding.Nop.NewDecoder()))
}
