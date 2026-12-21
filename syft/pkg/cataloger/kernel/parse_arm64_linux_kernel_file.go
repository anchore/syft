package kernel

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"iter"
	"regexp"

	"github.com/klauspost/compress/zstd"
	"github.com/mholt/archives"
	"github.com/pierrec/lz4/v4"
	"github.com/ulikunitz/xz/lzma"

	"github.com/anchore/syft/syft/internal/unionreader"
	"github.com/anchore/syft/syft/pkg"
)

const (
	// arm64 Image header; see https://github.com/torvalds/linux/blob/v6.18/Documentation/arch/arm64/booting.rst
	arm64ImageMagicOffset = 0x38

	arm64ImageHeaderSize = 64

	// bounds decode work on input that decodes to little; distro vmlinuz files are far smaller
	maxARM64KernelCompressedSize = 64 << 20

	// bounds the scan of each candidate image, and so a decompression bomb's CPU
	// time. The largest real Image seen is about 80 MB (Fedora 45).
	maxARM64KernelDecompressedSize = 256 << 20

	// zboot builds use "zstd -22 --ultra", whose window is 128 MiB
	maxARM64KernelZstdWindow = 128 << 20

	// the kernel builds with "lzma -9", whose dictionary is 64 MiB
	maxARM64KernelLzmaDict = 64 << 20

	// maxLinuxBannerLength bounds the reported banner; real ones are under 250 bytes.
	maxLinuxBannerLength = 512

	// real images have one or two banners; output packed with banners or
	// near-misses would otherwise cost a regex match per occurrence
	maxBannerCandidates = 16

	// zstd, xz and lzma allocate a window or dictionary (up to the limits above)
	// before their output can be checked for an arm64 header, so they share this
	// many slots across files scanned in parallel; the other decoders need little
	maxConcurrentCompressedScans = 2

	bannerScanChunkSize = 1 << 20

	// searched again with the next chunk, so a banner split across chunks is matched whole
	bannerScanCarry = len(linuxVersionPrefix) + maxLinuxBannerLength

	// EFI zboot header fields; see https://github.com/torvalds/linux/blob/v6.18/drivers/firmware/efi/libstub/zboot-header.S
	zbootMagicOffset         = 0x04
	zbootPayloadOffsetOffset = 0x08

	linuxVersionPrefix = "Linux version "

	// the most a legacy lz4 block decodes to
	lz4LegacyBlockSize = 8 << 20

	// a match's length grows by at most 255 per extra compressed byte
	lz4MaxExpansion = 256

	// PE/COFF header layout
	peHeaderOffsetOffset = 0x3c
	coffHeaderSize       = 24 // "PE\0\0" and the COFF file header
	peSectionHeaderSize  = 40
)

var (
	arm64ImageMagic = []byte{'A', 'R', 'M', 0x64}
	// linuxBannerPattern is ukify's Uname.TEXT_PATTERN, with the release limited
	// to the characters and length a kernel release uses.
	linuxBannerPattern = regexp.MustCompile(`^` + linuxVersionPrefix + `(\d{1,3}\.[\w.+~-]{1,64}) \(`)
	zbootMagic         = []byte("zimg")
	lz4LegacyMagic     = []byte{0x02, 0x21, 0x4c, 0x18}
	peMagic            = []byte("MZ")
	peSignature        = []byte("PE\x00\x00")

	compressedScans = make(chan struct{}, maxConcurrentCompressedScans)
)

// kernelCompressionFormat is a format the kernel build produces, recognized by
// magic as the kernel's own decompressor does. See
// https://github.com/torvalds/linux/blob/v6.18/scripts/Makefile.lib and
// https://github.com/torvalds/linux/blob/v6.18/lib/decompress.c
//
// TODO: lzo, and xz with the ARM64 BCJ filter (v6.12+), are not supported. No
// arm64 kernel we have checked ships either: 27 kernels across Ubuntu, Debian,
// RHEL clones, Fedora, Amazon Linux, SUSE, Alpine, Arch Linux ARM, NixOS,
// Flatcar and Raspberry Pi OS are all raw, gzip, or EFI zboot with gzip or
// zstd. lzo needs an lzop container parser around github.com/anchore/go-lzo,
// which decodes only raw LZO1X; BCJ needs an xz decoder that implements it.
type kernelCompressionFormat struct {
	magic       []byte
	open        func(io.Reader) (io.ReadCloser, error)
	largeWindow bool // takes a compressedScans slot
}

var kernelCompressionFormats = []kernelCompressionFormat{
	{[]byte{0x1f, 0x8b, 0x08}, archives.Gz{}.OpenReader, false},              // gzip
	{[]byte{0x28, 0xb5, 0x2f, 0xfd}, openZstd, true},                         // zstd
	{[]byte{0xfd, '7', 'z', 'X', 'Z', 0x00}, archives.Xz{}.OpenReader, true}, // xz: 64 MiB dictionary limit
	{[]byte{'B', 'Z', 'h'}, archives.Bz2{}.OpenReader, false},                // bzip2
	{lz4LegacyMagic, openLz4Legacy, false},                                   // lz4 legacy frame ("lz4 -l")
	{[]byte{0x5d, 0x00}, openLzma, true},                                     // lzma: properties byte and low dictionary byte
}

// TODO: reuse zstd decoders across files (one per slot) so concurrent decodes
// don't each allocate a fresh 128 MiB window.
func openZstd(r io.Reader) (io.ReadCloser, error) {
	return archives.Zstd{DecoderOptions: []zstd.DOption{
		zstd.WithDecoderMaxWindow(maxARM64KernelZstdWindow),
		zstd.WithDecoderConcurrency(1),
	}}.OpenReader(r)
}

func openLzma(r io.Reader) (io.ReadCloser, error) {
	lr, err := lzma.ReaderConfig{DictCap: maxARM64KernelLzmaDict}.NewReader(r)
	if err != nil {
		return nil, err
	}
	return asReadCloser(lr), nil
}

// asReadCloser returns r's own Close if it has one, so a decoder that later
// gains resources to release still gets closed.
func asReadCloser(r io.Reader) io.ReadCloser {
	if rc, ok := r.(io.ReadCloser); ok {
		return rc
	}
	return io.NopCloser(r)
}

// openLz4Legacy decodes the legacy lz4 frame ("lz4 -l"): the magic, then blocks
// of a little-endian u32 compressed size and a raw lz4 block. It doesn't use
// pierrec/lz4's stream reader, which allocates new buffers per block.
func openLz4Legacy(r io.Reader) (io.ReadCloser, error) {
	magic := make([]byte, len(lz4LegacyMagic))
	if _, err := io.ReadFull(r, magic); err != nil || !bytes.Equal(magic, lz4LegacyMagic) {
		return nil, errors.New("not a legacy lz4 frame")
	}
	return asReadCloser(&lz4LegacyReader{r: r}), nil
}

type lz4LegacyReader struct {
	r      io.Reader
	header [4]byte
	src    bytes.Buffer
	dst    []byte
	out    []byte // decoded bytes not yet returned
	err    error
}

func (l *lz4LegacyReader) Read(p []byte) (int, error) {
	for len(l.out) == 0 {
		if l.err != nil {
			return 0, l.err
		}
		l.err = l.nextBlock()
	}
	n := copy(p, l.out)
	l.out = l.out[n:]
	return n, nil
}

// nextBlock decodes the next block into l.out. The frame has no end marker: it
// ends at EOF, or at a size no block can have, such as the image size the
// kernel appends. Another magic starts a concatenated frame.
func (l *lz4LegacyReader) nextBlock() error {
	if _, err := io.ReadFull(l.r, l.header[:]); err != nil {
		return io.EOF
	}
	if bytes.Equal(l.header[:], lz4LegacyMagic) {
		return nil
	}
	size := int64(binary.LittleEndian.Uint32(l.header[:]))
	if size == 0 || size > int64(lz4.CompressBlockBound(lz4LegacyBlockSize)) {
		return io.EOF
	}
	// copy rather than allocate the declared size, so src grows only with real input
	l.src.Reset()
	if _, err := io.CopyN(&l.src, l.r, size); err != nil {
		return io.ErrUnexpectedEOF
	}
	if need := min(lz4LegacyBlockSize, lz4MaxExpansion*l.src.Len()); cap(l.dst) < need {
		l.dst = make([]byte, need)
	}
	n, err := lz4.UncompressBlock(l.src.Bytes(), l.dst[:cap(l.dst)])
	if err != nil {
		return err
	}
	l.out = l.dst[:n]
	return nil
}

// parseARM64LinuxKernelImage detects a raw arm64 Image, a whole-file compressed
// Image (Ubuntu), or an EFI zboot PE wrapping one (Amazon Linux, RHEL). It reads
// candidate offsets in place and scans decoded output in fixed-size chunks.
func parseARM64LinuxKernelImage(ctx context.Context, ur unionreader.UnionReader) (p pkg.LinuxKernel, ok bool) {
	// every unrecognized file matching a kernel glob gets here, so check the header first
	header := make([]byte, arm64ImageHeaderSize)
	n, err := ur.ReadAt(header, 0)
	if err != nil && !errors.Is(err, io.EOF) {
		return p, false
	}
	if !mayHoldARM64Image(header[:n]) {
		return p, false
	}
	size, err := ur.Seek(0, io.SeekEnd)
	if err != nil {
		return p, false
	}

	for offset := range candidateImageOffsets(ur, size) {
		version, extendedVersion, isImage, found := scanARM64ImageAt(ctx, ur, offset, size)
		if !isImage {
			continue
		}
		if !found {
			return p, false
		}
		return pkg.LinuxKernel{
			Architecture:    "arm64",
			Version:         version,
			ExtendedVersion: extendedVersion,
			Format:          "Image",
		}, true
	}
	return p, false
}

// mayHoldARM64Image applies candidateImageOffsets' checks to a file's first
// bytes, so it rejects only files the full parse would also reject.
func mayHoldARM64Image(header []byte) bool {
	if isARM64Image(header) || hasZbootMagic(header) || bytes.HasPrefix(header, peMagic) {
		return true
	}
	_, ok := compressionFormatOf(header)
	return ok
}

func compressionFormatOf(header []byte) (kernelCompressionFormat, bool) {
	for _, format := range kernelCompressionFormats {
		if bytes.HasPrefix(header, format.magic) {
			return format, true
		}
	}
	return kernelCompressionFormat{}, false
}

// scanARM64ImageAt scans the raw or compressed arm64 image at offset for its
// banner. isImage reports whether an arm64 image header was found there.
func scanARM64ImageAt(ctx context.Context, r io.ReaderAt, offset, size int64) (version, extendedVersion string, isImage, found bool) {
	return scanARM64ImageAtWithLimits(ctx, r, offset, size, maxARM64KernelCompressedSize, maxARM64KernelDecompressedSize)
}

// scanARM64ImageAtWithLimits takes the bounds as parameters so tests can exercise them cheaply.
func scanARM64ImageAtWithLimits(ctx context.Context, r io.ReaderAt, offset, size, maxCompressed, maxDecompressed int64) (version, extendedVersion string, isImage, found bool) {
	src := io.NewSectionReader(r, offset, size-offset)
	header := make([]byte, arm64ImageHeaderSize)
	n, _ := io.ReadFull(src, header)
	header = header[:n]
	if _, err := src.Seek(0, io.SeekStart); err != nil {
		return "", "", false, false
	}

	if isARM64Image(header) {
		return scanARM64Image(ctx, src, maxDecompressed)
	}
	format, ok := compressionFormatOf(header)
	if !ok {
		return "", "", false, false
	}
	if format.largeWindow {
		select {
		case compressedScans <- struct{}{}:
			defer func() { <-compressedScans }()
		case <-ctx.Done():
			return "", "", false, false
		}
	}
	rc, err := format.open(io.LimitReader(src, maxCompressed))
	if err != nil {
		return "", "", false, false
	}
	defer rc.Close()
	return scanARM64Image(ctx, rc, maxDecompressed)
}

// scanARM64Image checks for an arm64 image header before scanning the rest, so
// a decompression bomb that isn't a kernel costs one header's worth of decoding.
func scanARM64Image(ctx context.Context, r io.Reader, maxDecompressed int64) (version, extendedVersion string, isImage, found bool) {
	r = io.LimitReader(r, maxDecompressed)
	header := make([]byte, arm64ImageHeaderSize)
	if _, err := io.ReadFull(r, header); err != nil || !isARM64Image(header) {
		return "", "", false, false
	}
	version, extendedVersion, found = scanLinuxVersionBanner(ctx, io.MultiReader(bytes.NewReader(header), r))
	return version, extendedVersion, true, found
}

// candidateImageOffsets yields where an arm64 image may start: the file start, a
// zboot payload, and a PE .linux section (UKI, Ubuntu's stubble), which may hold
// a zboot image. Each is worked out only once the previous one has been tried,
// so a raw Image (which also starts with "MZ") isn't parsed as a PE.
func candidateImageOffsets(r io.ReaderAt, size int64) iter.Seq[int64] {
	return func(yield func(int64) bool) {
		if !yield(0) {
			return
		}
		if offset, ok := zbootPayloadOffset(r, 0, size); ok && !yield(offset) {
			return
		}
		section, ok := peSectionOffset(r, size, ".linux")
		if !ok || !yield(section) {
			return
		}
		if offset, ok := zbootPayloadOffset(r, section, size); ok {
			yield(section + offset)
		}
	}
}

// zbootPayloadOffset returns a zboot image's payload offset relative to base.
// The compression is taken from the payload's magic, not the header's name for
// it, which has changed across kernel versions.
func zbootPayloadOffset(r io.ReaderAt, base, size int64) (int64, bool) {
	header := make([]byte, zbootPayloadOffsetOffset+4)
	if _, err := r.ReadAt(header, base); err != nil || !hasZbootMagic(header) {
		return 0, false
	}
	offset := int64(binary.LittleEndian.Uint32(header[zbootPayloadOffsetOffset:]))
	if offset == 0 || base+offset >= size {
		return 0, false
	}
	return offset, true
}

func hasZbootMagic(data []byte) bool {
	return len(data) >= zbootMagicOffset+len(zbootMagic) &&
		bytes.Equal(data[zbootMagicOffset:zbootMagicOffset+len(zbootMagic)], zbootMagic)
}

// peSectionOffset returns the file offset of a PE section whose name fits in 8
// bytes. It doesn't use debug/pe, which allocates symbol tables and relocations
// at whatever sizes crafted headers declare.
func peSectionOffset(r io.ReaderAt, size int64, name string) (int64, bool) {
	dos := make([]byte, peHeaderOffsetOffset+4)
	if _, err := r.ReadAt(dos, 0); err != nil || !bytes.HasPrefix(dos, peMagic) {
		return 0, false
	}
	coffOffset := int64(binary.LittleEndian.Uint32(dos[peHeaderOffsetOffset:]))
	coff := make([]byte, coffHeaderSize)
	if _, err := r.ReadAt(coff, coffOffset); err != nil || !bytes.HasPrefix(coff, peSignature) {
		return 0, false
	}
	numberOfSections := int64(binary.LittleEndian.Uint16(coff[6:]))
	sizeOfOptionalHeader := int64(binary.LittleEndian.Uint16(coff[20:]))
	sectionTable := coffOffset + coffHeaderSize + sizeOfOptionalHeader

	want := make([]byte, 8)
	copy(want, name)
	section := make([]byte, peSectionHeaderSize)
	for i := range numberOfSections {
		if _, err := r.ReadAt(section, sectionTable+i*peSectionHeaderSize); err != nil {
			return 0, false
		}
		if !bytes.Equal(section[:8], want) {
			continue
		}
		sizeOfRawData := int64(binary.LittleEndian.Uint32(section[16:]))
		pointerToRawData := int64(binary.LittleEndian.Uint32(section[20:]))
		if sizeOfRawData == 0 || pointerToRawData == 0 || pointerToRawData >= size {
			return 0, false
		}
		return pointerToRawData, true
	}
	return 0, false
}

func isARM64Image(b []byte) bool {
	return len(b) > arm64ImageMagicOffset+len(arm64ImageMagic) &&
		bytes.Equal(b[arm64ImageMagicOffset:arm64ImageMagicOffset+len(arm64ImageMagic)], arm64ImageMagic)
}

// scanLinuxVersionBanner reads the "Linux version" banner from r in chunks. The
// release comes from the first match, as ukify and mkinitcpio do. Since v6.1 an
// image also holds a placeholder banner with the build number and date left
// empty (init/Makefile), so the extended version comes from the longest banner
// with that release. A read error keeps what was found, since payloads are often
// followed by unrelated bytes.
func scanLinuxVersionBanner(ctx context.Context, r io.Reader) (version, extendedVersion string, ok bool) {
	buf := make([]byte, bannerScanChunkSize+bannerScanCarry)
	n := 0
	candidates := 0
	for {
		if ctx.Err() != nil {
			return "", "", false
		}
		read, err := io.ReadFull(r, buf[n:])
		n += read
		done := err != nil
		complete := n
		if !done {
			complete = n - bannerScanCarry
		}
		for i := 0; ; i += len(linuxVersionPrefix) {
			next := bytes.Index(buf[i:n], []byte(linuxVersionPrefix))
			if next < 0 || i+next >= complete {
				break
			}
			i += next
			candidates++
			// i < complete, so a whole banner fits in buf[i:i+bannerScanCarry]
			if loc := linuxBannerPattern.FindSubmatchIndex(buf[i:min(n, i+bannerScanCarry)]); loc != nil {
				release, banner := bannerAt(buf[i:n], loc)
				if !ok {
					version, ok = string(release), true
				}
				if string(release) == version && len(banner) >= len(extendedVersion) {
					extendedVersion = string(banner)
				}
			}
			if candidates >= maxBannerCandidates {
				return version, extendedVersion, ok
			}
		}
		if done {
			return version, extendedVersion, ok
		}
		n = copy(buf, buf[complete:n])
	}
}

// bannerAt returns the release and full banner of a linuxBannerPattern match in b.
func bannerAt(b []byte, loc []int) (release, banner []byte) {
	release = b[loc[2]:loc[3]]
	rest := b[loc[2]:min(loc[2]+maxLinuxBannerLength, len(b))]
	// the banner ends at a NUL or newline; stopping at any non-printable byte
	// also keeps control characters out of the output
	if end := bytes.IndexFunc(rest, func(r rune) bool { return r < 0x20 || r >= 0x7f }); end >= 0 {
		rest = rest[:end]
	}
	return release, bytes.TrimSpace(rest)
}
