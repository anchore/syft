package archive

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"path"
	"runtime/debug"

	klauspostzip "github.com/klauspost/compress/zip"
	"github.com/klauspost/compress/zstd"
	"github.com/mholt/archives"

	"github.com/anchore/syft/internal"
	intFile "github.com/anchore/syft/internal/file"
	"github.com/anchore/syft/internal/log"
	"github.com/anchore/syft/syft/file"
)

// ErrUnsupportedFormat is returned for an archive in a format that is not extracted (see supportedExtractor).
var ErrUnsupportedFormat = errors.New("archive format is not supported")

// ErrNonZipFormat is returned by Extract with WithZipOnly when the content is not a zip archive.
var ErrNonZipFormat = errors.New("archive format is not zip")

// ErrInvalidZipFormat is returned when zip header parsing fails before any entries are extracted,
// letting callers distinguish a corrupt non-sniffed candidate from an I/O or limit error.
var ErrInvalidZipFormat = errors.New("invalid zip archive")

// ExtractOption configures optional behavior on Extract.
type ExtractOption func(*extractOptions)

type extractOptions struct {
	zipOnly bool
}

// WithZipOnly restricts Extract to zip archives (including stub-prefixed zips), returning
// ErrNonZipFormat for tar, compressed tar, or other non-zip content without opening stream
// decompressors for non-zip inputs.
func WithZipOnly() ExtractOption {
	return func(o *extractOptions) {
		o.zipOnly = true
	}
}

// Extract opens the archive read from r as its own filesystem, holding its bytes and entries within
// the limiter's bounds. It returns nil when the content is not an archive, ErrUnsupportedFormat when it
// is one that is not extracted, ErrNonZipFormat when WithZipOnly rejects a non-zip archive,
// ErrInvalidZipFormat when zip header parsing fails before any entries are extracted,
// ErrDiskLimitReached when the archive's own bytes cannot be placed within the disk limit, and
// ErrBudgetSpent when acquiring a non-seekable archive exceeds the decompression budget. The caller
// must Cleanup the result.
//
// archiveCoordinates are those of the archive file itself; every location the resolver returns
// extends them with its entry path (see file.Coordinates).
func Extract(ctx context.Context, r io.Reader, archiveCoordinates file.Coordinates, limiter *Limiter, exclusions Exclusions, opts ...ExtractOption) (*Resolver, error) {
	var cfg extractOptions
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}

	charge := limiter.charge()
	resolver := newResolver(ctx, archiveCoordinates, charge)
	archivePath := archiveCoordinates.FullNestedPath()

	// deferred so that a panic in a decoder still gives back the charge and removes any spill file
	succeeded := false
	defer func() {
		if !succeeded {
			resolver.Cleanup()
		}
	}()

	content, acquiredBlob, release, err := resolver.acquire(r)
	if err != nil {
		return nil, err
	}
	// the archive's own bytes are needed only until they are extracted and digested
	defer release()

	var format archives.Extractor
	if cfg.zipOnly {
		if err := identifyZipOnly(path.Base(archiveCoordinates.LocalPath()), content); err != nil {
			return nil, err
		}
		format = archives.Zip{}
	} else {
		format, err = identifyFormat(ctx, path.Base(archiveCoordinates.LocalPath()), content)
		if format == nil || err != nil {
			return nil, err
		}
	}

	if err := resolver.extractContent(ctx, format, &content, acquiredBlob, exclusions); err != nil {
		return nil, fmt.Errorf("unable to extract archive %q: %w", archivePath, err)
	}
	resolver.Digests = digestsOf(ctx, content, archivePath)
	succeeded = true
	return resolver, nil
}

// acquire makes the archive's own bytes random-access, which identifying, extracting and digesting
// them needs. Bytes that already are, such as a file on disk or an entry of a parent archive, are
// read in place and cost nothing. Anything else is held within the limits like an entry, and the
// returned release gives back what memory it takes; bytes spilled to disk stay until Cleanup.
// Reaching the disk limit yields ErrDiskLimitReached; exhausting the budget yields ErrBudgetSpent.
func (r *Resolver) acquire(content io.Reader) (ReaderAtSeeker, *blob, func(), error) {
	if ras, ok := content.(ReaderAtSeeker); ok {
		return ras, nil, func() {}, nil
	}
	var b blob
	if err := r.put(&b, content); err != nil {
		if errors.Is(err, ErrDiskLimitReached) || errors.Is(err, ErrBudgetSpent) {
			return nil, nil, nil, err
		}
		return nil, nil, nil, fmt.Errorf("unable to read archive content: %w", err)
	}
	return r.open(&b), &b, func() { r.discard(&b) }, nil
}

// identifyFormat returns the format able to extract this content, or nil when it is not an archive.
//
// Identification from the head of the stream wins: a tar holding one jar ends in that jar's central
// directory, and reading the tar as a zip would lose the rest. The end of the stream is consulted
// only when the head identifies nothing supported, which is how a zip appended to a launcher script (a
// Spring Boot executable jar) is found, and how a java resource adapter (a zip named .rar) is read.
func identifyFormat(ctx context.Context, name string, content ReaderAtSeeker) (archives.Extractor, error) {
	if _, err := content.Seek(0, io.SeekStart); err != nil {
		return nil, nil
	}
	format, _, err := intFile.IdentifyArchive(ctx, name, content)
	if err == nil {
		if extractor := supportedExtractor(format); extractor != nil {
			return extractor, nil
		}
	}
	if HasZipEndOfCentralDirectory(content) {
		return archives.Zip{}, nil
	}
	if err == nil && holdsFiles(format) {
		return nil, fmt.Errorf("%w: %s", ErrUnsupportedFormat, format.MediaType())
	}
	return nil, nil
}

// holdsFiles reports whether the format is an archive of files rather than a bare compression format,
// such as a gzipped man page, which holds one stream and is not cataloged as an archive.
func holdsFiles(format archives.Format) bool {
	switch f := format.(type) {
	case archives.CompressedArchive:
		return f.Extraction != nil
	case archives.Extractor:
		return true
	}
	return false
}

// supportedExtractor admits only the zip and tar families, the tar family optionally compressed. Other
// formats mholt identifies, such as 7z and rar, pull in decoders that have not been exercised against
// untrusted input here, so they are not opened until they are deliberately supported. A bare
// compression format, such as a gzipped file that is not a tar, is not extractable either.
func supportedExtractor(format archives.Format) archives.Extractor {
	switch f := format.(type) {
	case archives.Zip:
		return f
	case archives.Tar:
		return f
	case archives.CompressedArchive:
		if _, ok := f.Extraction.(archives.Tar); ok {
			return f
		}
	}
	return nil
}

func identifyZipOnly(name string, content ReaderAtSeeker) error {
	if IsZipArchive(context.Background(), name, content) {
		return nil
	}
	var head [tarBlockSize]byte
	n, err := content.ReadAt(head[:], 0)
	if (err == nil || errors.Is(err, io.EOF)) &&
		!hasNonZipHeadFormat(head[:n]) &&
		bytes.HasPrefix(head[:n], zipLocalFileHeaderSignature) {
		return ErrInvalidZipFormat
	}
	return ErrNonZipFormat
}

// IsZipArchive reports whether content is a structurally valid zip archive without opening any
// stream decompressors or consulting untrusted filenames. It deterministically rejects plain tar
// headers (single 512-byte checksum check), unambiguous compression stream magics, and unsupported
// archive magics (7z, rar) before validating the zip end-of-central-directory record, and recovers
// from any reader panic (including in Seek) by failing closed.
func IsZipArchive(_ context.Context, name string, content ReaderAtSeeker) (isZip bool) {
	if content == nil {
		return false
	}
	defer func() {
		if r := recover(); r != nil {
			log.WithFields("archive", name, "panic", r).Debugf("recovered panic while probing zip archive:\n%s", debug.Stack())
			isZip = false
		}
	}()
	defer func() {
		_, _ = content.Seek(0, io.SeekStart)
	}()

	var head [tarBlockSize]byte
	n, err := content.ReadAt(head[:], 0)
	if err != nil && !errors.Is(err, io.EOF) {
		return false
	}
	if hasNonZipHeadFormat(head[:n]) {
		return false
	}
	return HasZipEndOfCentralDirectory(content)
}

func hasNonZipHeadFormat(head []byte) bool {
	return hasTarHeader(head) ||
		bytes.HasPrefix(head, []byte{0x1f, 0x8b}) || // gzip
		(len(head) >= 4 && bytes.HasPrefix(head, []byte("BZh")) && head[3] >= '1' && head[3] <= '9') || // bzip2
		bytes.HasPrefix(head, []byte{0xfd, '7', 'z', 'X', 'Z', 0x00}) || // xz
		bytes.HasPrefix(head, []byte{0x28, 0xb5, 0x2f, 0xfd}) || // zstd
		bytes.HasPrefix(head, []byte("LZIP")) || // lzip
		bytes.HasPrefix(head, []byte{0x04, 0x22, 0x4d, 0x18}) || // lz4
		bytes.HasPrefix(head, []byte{0xff, 0x06, 0x00, 0x00, 's', 'N', 'a', 'P', 'p', 'Y'}) || // snappy framed
		bytes.HasPrefix(head, []byte{0xff, 0x06, 0x00, 0x00, 'M', 'i', 'n', 'L', 'z'}) || // minlz framed
		bytes.HasPrefix(head, []byte{'7', 'z', 0xbc, 0xaf, 0x27, 0x1c}) || // 7z
		bytes.HasPrefix(head, []byte{'R', 'a', 'r', '!', 0x1a, 0x07}) // rar
}

func zstdWindowCap(c *charge) uint64 {
	capBytes := uint64(maxZstdWindowBytes)
	if c == nil {
		return capBytes
	}
	l := c.limiter
	l.mu.Lock()
	limit, held := l.limits.MaxMemoryBytes, l.memory
	if limit == 0 {
		limit, held = l.limits.MaxDiskBytes, l.disk
	}
	l.mu.Unlock()
	if limit < 0 {
		return capBytes
	}
	avail := uint64(max(limit-held, 0))
	return min(capBytes, max(avail, zstd.MinWindowSize))
}

// hasTarHeader reports whether head begins with a valid 512-byte tar header block by verifying the
// octal header checksum (matching archive/tar's unsigned and signed rules) without looping over
// consecutive meta-headers.
func hasTarHeader(head []byte) bool {
	if len(head) < tarBlockSize {
		return false
	}
	chksumField := bytes.Trim(head[148:156], " \x00")
	if len(chksumField) == 0 {
		return false
	}
	var want int64
	for _, c := range chksumField {
		if c < '0' || c > '7' {
			return false
		}
		want = want*8 + int64(c-'0')
	}
	var unsigned, signed int64
	for i, b := range head[:tarBlockSize] {
		if i >= 148 && i < 156 {
			b = ' '
		}
		unsigned += int64(b)
		signed += int64(int8(b))
	}
	if want != unsigned && want != signed {
		return false
	}
	if bytes.Equal(head[257:263], []byte("ustar\x00")) || bytes.Equal(head[257:263], []byte("ustar ")) {
		return true
	}
	return head[0] != 0 && isTarOctalField(head[100:108]) && isTarOctalField(head[124:136])
}

func isTarOctalField(b []byte) bool {
	trimmed := bytes.Trim(b, " \x00")
	if len(trimmed) == 0 {
		return false
	}
	for _, c := range trimmed {
		if c < '0' || c > '7' {
			return false
		}
	}
	return true
}

// extract adds every entry of the archive. Reaching the disk limit stops the walk and marks the
// resolver truncated rather than failing.
func (r *Resolver) extract(ctx context.Context, format archives.Extractor, content ReaderAtSeeker, exclusions Exclusions) error {
	return r.extractContent(ctx, format, &content, nil, exclusions)
}

func (r *Resolver) extractContent(ctx context.Context, format archives.Extractor, content *ReaderAtSeeker, acquiredBlob *blob, exclusions Exclusions) error {
	_, isZip := format.(archives.Zip)
	var err error
	if isZip {
		meta, ok := parseZipEOCD(*content)
		if !ok {
			return ErrInvalidZipFormat
		}
		if meta.maxCDSpan > 0 {
			cdMem := estimateZipCDMemory(meta.records, max(meta.dirSize, meta.maxCDSpan))
			if cdMem > zipCDMemoryCap(r.charge) && len(r.held) > 0 {
				if spillErr := r.spill(); spillErr == nil && acquiredBlob != nil {
					*content = r.open(acquiredBlob)
				}
			}
			if cdMem > zipCDMemoryCap(r.charge) {
				r.finish()
				r.truncate(fmt.Errorf("extraction stopped: zip central directory exceeds memory limit"))
				return nil
			}
		}
		err = r.extractZip(ctx, *content, meta.size, exclusions)
	} else {
		if _, seekErr := (*content).Seek(0, io.SeekStart); seekErr != nil {
			return seekErr
		}
		var source io.Reader = *content
		if ca, ok := format.(archives.CompressedArchive); ok && ca.Compression != nil {
			// a compressed tar decompresses everything to reach each header, including entries skipped whole
			// and whatever an entry leaves unread, so the budget is charged for every byte the decoder
			// produces rather than for what is kept. A zip or a plain tar seeks past what it skips
			rc, openErr := ca.OpenReader(*content)
			if openErr != nil {
				return openErr
			}
			defer internal.CloseAndLogError(rc, "decompressor")
			source, format, r.metered = &meteredReader{ctx: ctx, reader: rc, budget: r.budget}, ca.Extraction, true
		}
		err = format.Extract(ctx, source, func(_ context.Context, f archives.FileInfo) error {
			hdr, ok := r.entryHeader(f)
			if !ok || exclusions.Excludes(hdr.Name) {
				return nil
			}
			if !f.Mode().IsRegular() {
				return r.add(hdr, nil)
			}
			entry, openErr := f.Open()
			if openErr != nil {
				log.WithFields("entry", hdr.Name, "error", openErr).Trace("unable to open archive entry, skipping it")
				return nil
			}
			defer func() {
				if closeErr := entry.Close(); closeErr != nil {
					log.WithFields("entry", hdr.Name, "error", closeErr).Trace("unable to close archive entry")
				}
			}()
			return r.add(hdr, entry)
		})
	}
	r.finish()
	if errors.Is(err, ErrDiskLimitReached) {
		r.truncate(fmt.Errorf("extraction stopped: %w", err))
		return nil
	}
	if errors.Is(err, ErrBudgetSpent) {
		r.truncate(fmt.Errorf("extraction stopped, possible decompression bomb: %w", err))
		return nil
	}
	if err != nil && ctx.Err() == nil && r.entries > 0 {
		// the stream broke partway (a truncated .tar.gz); what was read before that is still good
		r.truncate(fmt.Errorf("extraction stopped early: %w", err))
		return nil
	}
	if err != nil && r.entries == 0 && isZip &&
		(errors.Is(err, klauspostzip.ErrFormat) || errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, io.EOF)) {
		return fmt.Errorf("%w: %w", ErrInvalidZipFormat, err)
	}
	return err
}

type errReadCloser struct{ err error }

func (e errReadCloser) Read([]byte) (int, error) { return 0, e.err }
func (errReadCloser) Close() error               { return nil }

// extractZip opens content directly with klauspost/compress/zip using the size already validated by
// parseZipEOCD, so per-reader decompressors enforce bounded zstd windows and never return nil on
// corrupt headers, and symlink targets are read only after exclusions and metered against r.budget.
func (r *Resolver) extractZip(ctx context.Context, content ReaderAtSeeker, size int64, exclusions Exclusions) error {
	zr, err := klauspostzip.NewReader(content, size)
	if err != nil && !errors.Is(err, klauspostzip.ErrInsecurePath) {
		return err
	}

	zstdWin := zstdWindowCap(r.charge)
	zr.RegisterDecompressor(archives.ZipMethodZstd, func(in io.Reader) io.ReadCloser {
		dec, decErr := zstd.NewReader(in, zstd.WithDecoderMaxWindow(zstdWin), zstd.WithDecoderConcurrency(1))
		if decErr != nil {
			return errReadCloser{err: decErr}
		}
		return dec.IOReadCloser()
	})
	zr.RegisterDecompressor(archives.ZipMethodBzip2, func(in io.Reader) io.ReadCloser {
		rc, decErr := archives.Bz2{}.OpenReader(in)
		if decErr != nil {
			return errReadCloser{err: decErr}
		}
		return rc
	})
	zr.RegisterDecompressor(archives.ZipMethodXz, func(in io.Reader) io.ReadCloser {
		rc, decErr := archives.Xz{}.OpenReader(in)
		if decErr != nil {
			return errReadCloser{err: decErr}
		}
		return rc
	})

	for _, zf := range zr.File {
		if err := ctx.Err(); err != nil {
			return err
		}
		hdr, ok := r.entryHeader(archives.FileInfo{
			FileInfo:      zf.FileInfo(),
			NameInArchive: zf.Name,
		})
		if !ok || exclusions.Excludes(hdr.Name) {
			continue
		}
		if hdr.Typeflag == tar.TypeSymlink {
			linkTarget, linkErr := r.readZipLinkTarget(ctx, zf)
			if linkErr != nil {
				if errors.Is(linkErr, ErrBudgetSpent) || ctx.Err() != nil {
					return linkErr
				}
				r.truncate(fmt.Errorf("entry %q could not be read: %w", hdr.Name, linkErr))
				continue
			}
			hdr.Linkname = linkTarget
			if err := r.add(hdr, nil); err != nil {
				return err
			}
			continue
		}
		if hdr.Typeflag != tar.TypeReg {
			if err := r.add(hdr, nil); err != nil {
				return err
			}
			continue
		}
		entry, openErr := zf.Open()
		if openErr != nil {
			log.WithFields("entry", hdr.Name, "error", openErr).Trace("unable to open archive entry, skipping it")
			continue
		}
		addErr := r.add(hdr, entry)
		if closeErr := entry.Close(); closeErr != nil {
			log.WithFields("entry", hdr.Name, "error", closeErr).Trace("unable to close archive entry")
		}
		if addErr != nil {
			return addErr
		}
	}
	return nil
}

func (r *Resolver) readZipLinkTarget(ctx context.Context, zf *klauspostzip.File) (string, error) {
	rc, err := zf.Open()
	if err != nil {
		return "", err
	}
	defer func() { _ = rc.Close() }()

	metered := &meteredReader{ctx: ctx, reader: rc, budget: r.budget}
	target, err := io.ReadAll(io.LimitReader(metered, maxZipLinkTargetBytes+1))
	if err != nil {
		return "", err
	}
	if len(target) > maxZipLinkTargetBytes {
		return "", fmt.Errorf("link target exceeds %d bytes", maxZipLinkTargetBytes)
	}
	return string(target), nil
}

// archiveDigestHashes are the digests taken of an archive as a whole: SHA-1, matching what the java
// cataloger reports for a jar.
var archiveDigestHashes = []crypto.Hash{crypto.SHA1}

// digestsOf digests the archive's own bytes while they are in hand. A failure is logged and returns
// nothing rather than discarding an archive that extracted fine.
func digestsOf(ctx context.Context, content ReaderAtSeeker, archivePath string) []file.Digest {
	if _, err := content.Seek(0, io.SeekStart); err != nil {
		log.WithFields("archive", archivePath, "error", err).Trace("unable to rewind archive content for digests")
		return nil
	}
	digests, err := intFile.NewDigestsFromFile(ctx, io.NopCloser(content), archiveDigestHashes)
	if err != nil {
		log.WithFields("archive", archivePath, "error", err).Trace("unable to digest archive")
		return nil
	}
	return digests
}

var (
	// zipLocalFileHeaderSignature starts every entry in a zip.
	zipLocalFileHeaderSignature = []byte{'P', 'K', 0x03, 0x04}

	// zipCDHeaderSignature starts every central directory file header in a zip.
	zipCDHeaderSignature = []byte{'P', 'K', 0x01, 0x02}

	// zipEOCDSignature starts the end-of-central-directory record that closes every zip. Readers
	// locate the central directory from it, which is why a zip with data prepended still opens.
	zipEOCDSignature = []byte{'P', 'K', 0x05, 0x06}

	// zip64EOCDLocatorSignature starts the ZIP64 end-of-central-directory locator.
	zip64EOCDLocatorSignature = []byte{'P', 'K', 0x06, 0x07}

	// zip64EOCDSignature starts the ZIP64 end-of-central-directory record.
	zip64EOCDSignature = []byte{'P', 'K', 0x06, 0x06}
)

const (
	// maxAppendedArchiveStubBytes is how far into an unseekable stream an appended zip's first
	// entry is looked for. A Spring Boot launcher stub is about 9 KB.
	maxAppendedArchiveStubBytes = 64 * 1024

	// maxZstdWindowBytes matches zstd CLI's default safe decode limit (128 MiB, windowLog=27),
	// avoiding klauspost's 512 MiB default window on method-93 zip entries.
	maxZstdWindowBytes = 128 << 20

	tarBlockSize          = 512
	maxZipLinkTargetBytes = 32 * 1024

	zipEOCDMinLen       = 22
	zipCDHeaderMinLen   = 46
	zip64EOCDLocatorLen = 20
	zip64EOCDMinLen     = 56

	// approxZipCDBytesPerEntry estimates per-entry heap allocated by klauspost/compress/zip when
	// materializing the central directory (File struct + []*File pointer + overhead).
	approxZipCDBytesPerEntry = 256

	// maxZipCDMemoryBytes is the upper bound on zip central directory memory even when Limits are
	// unbounded, preventing multi-gigabyte preallocations on crafted ZIP64 trailers.
	maxZipCDMemoryBytes = 256 << 20

	// maxZipEOCDSearch matches klauspost/compress/zip's tail search window (65 KiB).
	maxZipEOCDSearch = 65 * 1024
)

type zipEOCDMeta struct {
	size      int64
	records   uint64
	dirSize   uint64
	maxCDSpan uint64
}

func estimateZipCDMemory(records, dirSize uint64) int64 {
	// Include dirSize/zipCDHeaderMinLen so a non-ZIP64 archive whose 16-bit record count wrapped
	// modulo 65536 still estimates every central directory entry that zip.NewReader will allocate.
	entries := max(records, dirSize/zipCDHeaderMinLen)
	if entries > math.MaxInt64/approxZipCDBytesPerEntry {
		return math.MaxInt64
	}
	est := entries * approxZipCDBytesPerEntry
	if dirSize > uint64(math.MaxInt64)-est {
		return math.MaxInt64
	}
	return int64(est + dirSize)
}

func zipCDMemoryCap(c *charge) int64 {
	if c == nil {
		return maxZipCDMemoryBytes
	}
	l := c.limiter
	l.mu.Lock()
	defer l.mu.Unlock()
	limit, held := l.limits.MaxMemoryBytes, l.memory
	if limit == 0 {
		limit, held = l.limits.MaxDiskBytes, l.disk
	}
	if limit < 0 {
		return maxZipCDMemoryBytes
	}
	avail := max(limit-held, 0)
	return min(avail, maxZipCDMemoryBytes)
}

// MayHideAnAppendedArchive reports whether r may carry an appended zip archive. For a random-access
// reader it checks for a valid zip end-of-central-directory record at the end of the file (handling
// launchers of any size, such as multi-megabyte self-extracting executables) and rewinds to the
// start. For a stream that cannot seek, it falls back to scanning the first 64 KiB for a zip entry
// signature and returns a reader replaying what was consumed.
func MayHideAnAppendedArchive(r io.Reader) (io.Reader, bool) {
	if ras, ok := r.(ReaderAtSeeker); ok {
		found := HasZipEndOfCentralDirectory(ras)
		if _, err := ras.Seek(0, io.SeekStart); err != nil {
			return r, false
		}
		return r, found
	}

	head := make([]byte, maxAppendedArchiveStubBytes)
	n, err := io.ReadFull(r, head)
	if err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, io.ErrUnexpectedEOF) {
		return r, false
	}
	head = head[:n]
	found := bytes.Contains(head, zipLocalFileHeaderSignature)

	if seeker, ok := r.(io.Seeker); ok {
		if _, err := seeker.Seek(0, io.SeekStart); err == nil {
			return r, found
		}
	}
	return io.MultiReader(bytes.NewReader(head), r), found
}

// HasZipEndOfCentralDirectory reports whether the content ends in a structurally valid zip
// end-of-central-directory record, performing only bounded O(1)-memory reads (65 KiB tail window,
// optional ZIP64 locator + EOCD, and the first 46-byte central directory header) so non-zip
// binaries and crafted trailers cannot trigger unbounded allocation or central directory parsing.
func HasZipEndOfCentralDirectory(r ReaderAtSeeker) bool {
	_, ok := parseZipEOCD(r)
	return ok
}

func parseZipEOCD(r ReaderAtSeeker) (zipEOCDMeta, bool) {
	size, err := r.Seek(0, io.SeekEnd)
	if err != nil || size < zipEOCDMinLen {
		return zipEOCDMeta{}, false
	}
	window := min(size, int64(maxZipEOCDSearch))
	buf := make([]byte, window)
	n, err := r.ReadAt(buf, size-window)
	if (err != nil && !errors.Is(err, io.EOF)) || n < int(window) {
		return zipEOCDMeta{}, false
	}
	// Scan backwards in-memory through buf skipping PK\x05\x06 bytes inside comments whose decoded
	// comment length exceeds the remaining tail, then validate at most one candidate EOCD.
	end := len(buf) - zipEOCDMinLen + len(zipEOCDSignature)
	for end >= len(zipEOCDSignature) {
		idx := bytes.LastIndex(buf[:end], zipEOCDSignature)
		if idx < 0 {
			return zipEOCDMeta{}, false
		}
		commentLen := int(binary.LittleEndian.Uint16(buf[idx+20 : idx+22]))
		if zipEOCDMinLen+commentLen <= len(buf)-idx {
			return parseValidZipEOCD(r, buf, size-window, size, idx, commentLen)
		}
		end = idx
	}
	return zipEOCDMeta{}, false
}

func parseValidZipEOCD(r io.ReaderAt, window []byte, windowStart, size int64, idx, commentLen int) (zipEOCDMeta, bool) {
	tail := window[idx:]
	eocdPos := windowStart + int64(idx)
	records := uint64(binary.LittleEndian.Uint16(tail[10:12]))
	dirSize := uint64(binary.LittleEndian.Uint32(tail[12:16]))
	dirOff := uint64(binary.LittleEndian.Uint32(tail[16:20]))

	if records == 0xffff || dirSize == 0xffffffff || dirOff == 0xffffffff {
		z64Pos, z64Recs, z64Size, z64Off, status := readZip64EOCD(r, window, windowStart, size, eocdPos)
		if status < 0 {
			return zipEOCDMeta{}, false
		}
		if status > 0 {
			eocdPos, records, dirSize, dirOff = z64Pos, z64Recs, z64Size, z64Off
		}
	}

	if dirSize > uint64(eocdPos) || dirOff > uint64(eocdPos)-dirSize || records > dirSize/zipCDHeaderMinLen {
		return zipEOCDMeta{}, false
	}

	cdPos := eocdPos - int64(dirSize)
	// Mirror klauspost/compress/zip/reader.go:653-659: whenever baseOffset = cdPos - dirOff > 0
	// (including when records == 0), zip.NewReader probes dirOff against size-dirOff and resets
	// baseOffset to 0 if a valid CD header sits there, then scans sequentially up to size.
	if int64(dirOff) < cdPos {
		avail := uint64(size - int64(dirOff))
		if validZipCDHeader(r, window, windowStart, size, int64(dirOff), avail) {
			return zipEOCDMeta{size: size, records: records, dirSize: dirSize, maxCDSpan: avail}, true
		}
	}

	if records == 0 && dirSize == 0 {
		return zipEOCDMeta{size: size}, zipEOCDMinLen+commentLen == len(tail)
	}

	if validZipCDHeader(r, window, windowStart, size, cdPos, dirSize) {
		return zipEOCDMeta{size: size, records: records, dirSize: dirSize, maxCDSpan: uint64(size - cdPos)}, true
	}
	return zipEOCDMeta{}, false
}

func readZip64EOCD(r io.ReaderAt, window []byte, windowStart, size, eocdPos int64) (pos int64, records, dirSize, dirOff uint64, status int) {
	if eocdPos < zip64EOCDLocatorLen {
		return 0, 0, 0, 0, 0
	}
	var loc [zip64EOCDLocatorLen]byte
	if !readWindowOrAt(r, window, windowStart, eocdPos-zip64EOCDLocatorLen, loc[:]) {
		return 0, 0, 0, 0, -1
	}
	if !bytes.Equal(loc[:4], zip64EOCDLocatorSignature) {
		return 0, 0, 0, 0, 0
	}
	diskNbr := binary.LittleEndian.Uint32(loc[4:8])
	zip64Offset := binary.LittleEndian.Uint64(loc[8:16])
	totalDisks := binary.LittleEndian.Uint32(loc[16:20])
	if diskNbr != 0 || totalDisks != 1 {
		return 0, 0, 0, 0, 0
	}
	if size < zip64EOCDMinLen || zip64Offset > uint64(size-zip64EOCDMinLen) {
		return 0, 0, 0, 0, -1
	}
	var z64 [zip64EOCDMinLen]byte
	if !readWindowOrAt(r, window, windowStart, int64(zip64Offset), z64[:]) || !bytes.Equal(z64[:4], zip64EOCDSignature) {
		return 0, 0, 0, 0, -1
	}
	return int64(zip64Offset),
		binary.LittleEndian.Uint64(z64[32:40]),
		binary.LittleEndian.Uint64(z64[40:48]),
		binary.LittleEndian.Uint64(z64[48:56]),
		1
}

func validZipCDHeader(r io.ReaderAt, window []byte, windowStart, size, offset int64, dirSize uint64) bool {
	if dirSize < zipCDHeaderMinLen || offset < 0 || size-offset < zipCDHeaderMinLen {
		return false
	}
	var hdr [zipCDHeaderMinLen]byte
	if !readWindowOrAt(r, window, windowStart, offset, hdr[:]) || !bytes.Equal(hdr[:4], zipCDHeaderSignature) {
		return false
	}
	entryLen := uint64(zipCDHeaderMinLen) +
		uint64(binary.LittleEndian.Uint16(hdr[28:30])) +
		uint64(binary.LittleEndian.Uint16(hdr[30:32])) +
		uint64(binary.LittleEndian.Uint16(hdr[32:34]))
	return entryLen <= dirSize && entryLen <= uint64(size-offset)
}

func readWindowOrAt(r io.ReaderAt, window []byte, windowStart, offset int64, dst []byte) bool {
	if offset < 0 {
		return false
	}
	if len(dst) <= len(window) && offset >= windowStart && offset-windowStart <= int64(len(window)-len(dst)) {
		rel := offset - windowStart
		copy(dst, window[rel:rel+int64(len(dst))])
		return true
	}
	n, err := r.ReadAt(dst, offset)
	return n == len(dst) && (err == nil || errors.Is(err, io.EOF))
}
