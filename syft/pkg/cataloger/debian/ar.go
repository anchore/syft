package debian

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
)

const (
	arGlobalHeader       = "!<arch>\n"
	arHeaderSize         = 60
	arHeaderTrailer      = "`\n"
	arMaxExtendedNameLen = 4096
)

var (
	errInvalidArHeader = errors.New("invalid ar member header")
	errNegativeArSize  = errors.New("negative ar member size")
)

type arHeader struct {
	Name string
	Size int64
	Mode int64
}

// arReader streams members sequentially from a Unix ar archive (POSIX/GNU/BSD framing, as used by .deb and .ipk).
type arReader struct {
	r         io.Reader
	remaining int64
	pad       int64
}

// newArReader validates the 8-byte global ar header and returns a streaming member reader.
func newArReader(r io.Reader) (*arReader, error) {
	var magic [len(arGlobalHeader)]byte
	if _, err := io.ReadFull(r, magic[:]); err != nil {
		return nil, fmt.Errorf("failed to read ar header: %w", err)
	}

	if string(magic[:]) != arGlobalHeader {
		return nil, fmt.Errorf("expected ar header %q, got %q", arGlobalHeader, string(magic[:]))
	}

	return &arReader{r: r}, nil
}

// Next advances to the next archive member and returns its validated header.
// It returns io.EOF when no more members remain.
func (r *arReader) Next() (*arHeader, error) {
	if err := r.skipPending(); err != nil {
		return nil, err
	}

	var buf [arHeaderSize]byte
	if _, err := io.ReadFull(r.r, buf[:]); err != nil {
		return nil, err
	}

	hdr, err := parseArHeader(buf)
	if err != nil {
		return nil, err
	}

	r.remaining = hdr.Size
	r.pad = hdr.Size & 1

	if strings.HasPrefix(hdr.Name, "#1/") {
		if err := r.readBSDExtendedName(hdr); err != nil {
			r.remaining = 0
			r.pad = 0
			return nil, err
		}
	}

	return hdr, nil
}

// Read reads up to len(p) bytes from the current archive member body.
func (r *arReader) Read(p []byte) (int, error) {
	if r.remaining <= 0 {
		return 0, io.EOF
	}
	if int64(len(p)) > r.remaining {
		p = p[:r.remaining]
	}

	n, err := r.r.Read(p)
	r.remaining -= int64(n)
	if errors.Is(err, io.EOF) && r.remaining > 0 {
		return n, io.ErrUnexpectedEOF
	}
	return n, err
}

func (r *arReader) skipPending() error {
	if r.remaining > 0 {
		skip := r.remaining
		r.remaining = 0
		if _, err := io.CopyN(io.Discard, r.r, skip); err != nil {
			r.pad = 0
			if errors.Is(err, io.EOF) {
				return io.ErrUnexpectedEOF
			}
			return err
		}
	}

	if r.pad > 0 {
		r.pad = 0
		var padByte [1]byte
		if _, err := io.ReadFull(r.r, padByte[:]); err != nil {
			return err
		}
	}

	return nil
}

func (r *arReader) readBSDExtendedName(hdr *arHeader) error {
	lenStr := strings.TrimPrefix(hdr.Name, "#1/")
	nameLen, err := strconv.ParseInt(lenStr, 10, 64)
	if err != nil || nameLen <= 0 || nameLen > arMaxExtendedNameLen || nameLen > hdr.Size {
		return fmt.Errorf("%w: invalid BSD extended name length %q", errInvalidArHeader, hdr.Name)
	}

	nameBuf := make([]byte, nameLen)
	if _, err := io.ReadFull(r.r, nameBuf); err != nil {
		if errors.Is(err, io.EOF) {
			return io.ErrUnexpectedEOF
		}
		return err
	}

	hdr.Name = string(bytes.TrimRight(nameBuf, "\x00"))
	hdr.Size -= nameLen
	r.remaining = hdr.Size
	return nil
}

func parseArHeader(buf [arHeaderSize]byte) (*arHeader, error) {
	if string(buf[58:60]) != arHeaderTrailer {
		return nil, fmt.Errorf("%w: unexpected trailer %q", errInvalidArHeader, string(buf[58:60]))
	}

	size, err := parseArSize(buf[48:58])
	if err != nil {
		return nil, err
	}

	mode, err := parseArOctal(buf[40:48])
	if err != nil {
		return nil, fmt.Errorf("%w: invalid mode: %w", errInvalidArHeader, err)
	}

	name := strings.TrimRight(string(buf[0:16]), " ")
	if name != "/" && name != "//" {
		name = strings.TrimSuffix(name, "/")
	}

	return &arHeader{
		Name: name,
		Size: size,
		Mode: mode,
	}, nil
}

func parseArSize(field []byte) (int64, error) {
	trimmed := strings.Trim(string(field), " ")
	if trimmed == "" {
		return 0, fmt.Errorf("%w: empty size field", errInvalidArHeader)
	}

	size, err := strconv.ParseInt(trimmed, 10, 64)
	if err != nil {
		return 0, fmt.Errorf("%w: invalid size %q: %w", errInvalidArHeader, trimmed, err)
	}
	if size < 0 {
		return 0, fmt.Errorf("%w: %d", errNegativeArSize, size)
	}

	return size, nil
}

func parseArOctal(field []byte) (int64, error) {
	trimmed := strings.Trim(string(field), " ")
	if trimmed == "" {
		return 0, nil
	}

	val, err := strconv.ParseInt(trimmed, 8, 64)
	if err != nil || val < 0 {
		return 0, fmt.Errorf("invalid octal value %q", trimmed)
	}

	return val, nil
}
