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
	// arm64ImageMagicOffset is the offset of the arm64 Linux kernel image magic
	// (0x644d5241, "ARM\x64") in the image header; see
	// Documentation/arch/arm64/booting.rst in the kernel source tree.
	arm64ImageMagicOffset = 0x38

	// arm64ImageHeaderSize is the size of the arm64 Image header, and enough of
	// any file to tell whether it can hold an image (see mayHoldARM64Image).
	arm64ImageHeaderSize = 64

	// maxARM64KernelCompressedSize bounds how much compressed input is fed to a
	// decoder (distro vmlinuz files are far smaller). Nothing is buffered, so this
	// bounds decode work on input that decodes to little, not memory.
	maxARM64KernelCompressedSize = 64 << 20

	// maxARM64KernelDecompressedSize bounds how much of an image, raw or decoded,
	// is scanned per candidate offset. Images are streamed through a fixed-size
	// buffer, so this bounds CPU time on a decompression bomb, not memory. The
	// largest real decompressed Image seen is about 80 MB (Fedora 45).
	maxARM64KernelDecompressedSize = 256 << 20

	// maxARM64KernelZstdWindow is the largest zstd window accepted: the kernel's
	// zboot builds use "zstd -22 --ultra", whose window is 128 MiB.
	maxARM64KernelZstdWindow = 128 << 20

	// maxARM64KernelLzmaDict is the largest .lzma dictionary accepted, checked
	// before it is allocated. The kernel builds with "lzma -9", whose dictionary
	// is 64 MiB. (xz dictionaries get the same limit inside mholt/archives.)
	maxARM64KernelLzmaDict = 64 << 20

	// maxLinuxBannerLength bounds the reported banner; real ones are under 250 bytes.
	maxLinuxBannerLength = 512

	// maxBannerCandidates bounds how many occurrences of "Linux version " are
	// matched against linuxBannerPattern per image. Real images have one, or
	// two since v6.1 (see scanLinuxVersionBanner); without a bound, decoded
	// output packed with banners or near-misses costs a match attempt (and an
	// allocation, if it matches) per occurrence, seconds per crafted file.
	maxBannerCandidates = 16

	// maxConcurrentCompressedScans bounds how many compressed candidates are
	// decoded at once across the process. A decoder allocates its window or
	// dictionary (up to the max* limits above) before the decoded bytes can be
	// checked for an arm64 image header, so without this bound a directory of
	// small crafted files scanned in parallel costs that much memory per file.
	maxConcurrentCompressedScans = 2

	// bannerScanChunkSize is how much decoded output is searched at a time.
	bannerScanChunkSize = 1 << 20

	// bannerScanCarry is how many bytes at the end of each chunk are searched
	// again with the next one: enough to hold "Linux version " plus a full
	// banner, so a banner split across chunks is still found whole.
	bannerScanCarry = len(linuxVersionPrefix) + maxLinuxBannerLength

	// EFI zboot header fields; see drivers/firmware/efi/libstub/zboot-header.S.
	zbootMagicOffset         = 0x04
	zbootPayloadOffsetOffset = 0x08

	linuxVersionPrefix = "Linux version "

	// lz4LegacyBlockSize is the most a block of the legacy lz4 frame decodes to.
	lz4LegacyBlockSize = 8 << 20

	// lz4MaxExpansion bounds how many bytes an lz4 block decodes to per
	// compressed byte: a match's length grows by at most 255 per extra byte.
	lz4MaxExpansion = 256

	// PE/COFF header layout; see the PE format specification.
	peHeaderOffsetOffset = 0x3c
	coffHeaderSize       = 24 // "PE\0\0" and the COFF file header
	peSectionHeaderSize  = 40
)

var (
	arm64ImageMagic = []byte{'A', 'R', 'M', 0x64}
	// linuxBannerPattern matches the "Linux version <release> (" banner. It follows
	// systemd ukify's pattern for reading uname -r from a kernel image
	// (src/ukify/ukify.py, Uname.TEXT_PATTERN, used by scrape_generic; see
	// scanLinuxVersionBanner for which match is used), except
	// that the major version may have more than one digit and the release is
	// limited to the characters and length a kernel release uses, so crafted
	// input can't put control characters or megabytes of text into the package
	// version. Requiring " (" after the release skips stray "Linux version "
	// text, e.g. in a built-in initramfs.
	// It is anchored: scanLinuxVersionBanner finds the prefix and matches there.
	linuxBannerPattern = regexp.MustCompile(`^` + linuxVersionPrefix + `(\d{1,3}\.[\w.+~-]{1,64}) \(`)
	zbootMagic         = []byte("zimg")
	lz4LegacyMagic     = []byte{0x02, 0x21, 0x4c, 0x18}
	peMagic            = []byte("MZ")
	peSignature        = []byte("PE\x00\x00")

	compressedScans = make(chan struct{}, maxConcurrentCompressedScans)
)

// kernelCompressionFormat pairs a compression stream magic with a decoder, used
// to decompress an arm64 kernel image found at one of the offsets returned by
// candidateImageOffsets. The magics and formats are the ones the kernel's own
// build produces (cmd_gzip, cmd_bzip2, cmd_lzma, cmd_xzkern, cmd_lz4 and
// cmd_zstd22 in scripts/Makefile.lib), recognized the way lib/decompress.c does.
// Not covered: lzo (no lzop container decoder in Go yet), and xz streams using
// the ARM64 BCJ filter, which scripts/xz_wrap.sh adds from v6.12 and no Go xz
// decoder supports.
//
// Every decoder has bounded memory, set by the format or by the option given
// here; see the max* constants.
type kernelCompressionFormat struct {
	magic []byte
	open  func(io.Reader) (io.ReadCloser, error)
}

var kernelCompressionFormats = []kernelCompressionFormat{
	{[]byte{0x1f, 0x8b, 0x08}, archives.Gz{}.OpenReader},               // gzip
	{[]byte{0x28, 0xb5, 0x2f, 0xfd}, openZstd},                         // zstd
	{[]byte{0xfd, '7', 'z', 'X', 'Z', 0x00}, archives.Xz{}.OpenReader}, // xz: 64 MiB dictionary limit
	{[]byte{'B', 'Z', 'h'}, archives.Bz2{}.OpenReader},                 // bzip2
	{lz4LegacyMagic, openLz4Legacy},                                    // lz4 legacy frame ("lz4 -l")
	{[]byte{0x5d, 0x00}, openLzma},                                     // lzma: properties byte and low dictionary byte
}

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
	return io.NopCloser(lr), nil
}

// openLz4Legacy decodes the legacy lz4 frame that "lz4 -l" writes, as the
// kernel's cmd_lz4 does: the magic, then blocks, each a little-endian u32
// compressed size and that many bytes of a raw lz4 block decoding to at most
// lz4LegacyBlockSize. pierrec/lz4's stream reader handles this format, but
// allocates new block buffers as it goes (about a byte per decoded byte), so
// this decodes block by block with pierrec/lz4 into two buffers reused
// throughout. They grow to what the blocks read so far need, so a small file
// costs little whatever its block headers claim.
func openLz4Legacy(r io.Reader) (io.ReadCloser, error) {
	magic := make([]byte, len(lz4LegacyMagic))
	if _, err := io.ReadFull(r, magic); err != nil || !bytes.Equal(magic, lz4LegacyMagic) {
		return nil, errors.New("not a legacy lz4 frame")
	}
	return io.NopCloser(&lz4LegacyReader{r: r}), nil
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
	// copying rather than reading into a buffer of the declared size means the
	// buffer only grows as far as the bytes that are actually there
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

// parseARM64LinuxKernelImage detects arm64 kernel images, which deitch/magic
// does not recognize (its "Linux kernel" test keys off x86-specific bytes).
// arm64 distro kernels are shipped as a raw Image, a whole-file compressed
// Image (e.g. Ubuntu), or an EFI zboot PE binary wrapping a compressed Image
// (Amazon Linux, RHEL).
//
// The file is never read into memory: candidate offsets are read in place and
// decoded output is scanned in fixed-size chunks.
func parseARM64LinuxKernelImage(ctx context.Context, ur unionreader.UnionReader) (p pkg.LinuxKernel, ok bool) {
	// every file matching a kernel glob that deitch/magic doesn't recognize gets
	// here (ELF vmlinux files, other architectures, anything named kernel-*), so
	// look at the header before doing anything else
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

// mayHoldARM64Image reports whether a file starting with header could hold an
// arm64 image at one of the offsets candidateImageOffsets returns. It applies
// the same checks to the file's first bytes, so it rejects only files that
// parseARM64LinuxKernelImage would also reject.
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

// scanARM64ImageAt looks for an arm64 image starting at offset, raw or as a
// compression stream chosen by its magic, and scans it for the version banner.
// isImage reports whether an arm64 image header was found there at all.
// Compressed streams wait for one of the compressedScans slots.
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
	select {
	case compressedScans <- struct{}{}:
		defer func() { <-compressedScans }()
	case <-ctx.Done():
		return "", "", false, false
	}
	rc, err := format.open(io.LimitReader(src, maxCompressed))
	if err != nil {
		return "", "", false, false
	}
	defer rc.Close()
	return scanARM64Image(ctx, rc, maxDecompressed)
}

// scanARM64Image checks that r starts with an arm64 image header, and only
// then scans the rest for the version banner, up to maxDecompressed bytes.
// Checking the header first means a decompression bomb that isn't a kernel
// costs one header's worth of decoding time. (Its decoder may still allocate
// a window or dictionary up front; maxConcurrentCompressedScans bounds that.)
func scanARM64Image(ctx context.Context, r io.Reader, maxDecompressed int64) (version, extendedVersion string, isImage, found bool) {
	r = io.LimitReader(r, maxDecompressed)
	header := make([]byte, arm64ImageHeaderSize)
	if _, err := io.ReadFull(r, header); err != nil || !isARM64Image(header) {
		return "", "", false, false
	}
	version, extendedVersion, found = scanLinuxVersionBanner(ctx, io.MultiReader(bytes.NewReader(header), r))
	return version, extendedVersion, true, found
}

// candidateImageOffsets yields the offsets where an arm64 image may start:
// the start of the file (a raw Image, or a whole-file Image.gz as Ubuntu ships),
// the payload of an EFI zboot image (Amazon Linux, RHEL, Fedora), and the
// .linux section of a PE such as a UKI or Ubuntu's stubble, which may itself
// hold a zboot image. Each is only worked out once the ones before it have
// been tried, so a raw Image (which starts with "MZ" too, for its EFI stub)
// isn't parsed as a PE.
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

// zbootPayloadOffset returns the offset, relative to base, of the compressed
// payload of an EFI zboot image starting at base. The compression type is taken
// from the payload's own magic rather than the header's name for it, which has
// varied across kernel versions (e.g. "zstd22" before v6.13).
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

// peSectionOffset returns the file offset of the named section of a PE image.
// It reads only the headers it needs: debug/pe also reads the COFF symbol
// table and every section's relocations, allocating whatever sizes the
// headers declare, which crafted input can make several times the file's size.
// name must fit the 8-byte section header name (no long-name lookup).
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

// isARM64Image reports whether b starts with an arm64 kernel image header.
func isARM64Image(b []byte) bool {
	return len(b) > arm64ImageMagicOffset+len(arm64ImageMagic) &&
		bytes.Equal(b[arm64ImageMagicOffset:arm64ImageMagicOffset+len(arm64ImageMagic)], arm64ImageMagic)
}

// scanLinuxVersionBanner extracts the version from the "Linux version ..."
// banner string embedded in every kernel image, reading r in fixed-size chunks.
//
// The release comes from the first match, as ukify (scrape_generic, re.search)
// and mkinitcpio (kver_generic, grep -m1) take it: the banner is in .rodata,
// ahead of anything a later match could come from, such as a built-in
// initramfs.
//
// Since v6.1 an image holds two banners (kernel commit 2df8220cc511): a weak
// linux_banner in init/version.c and the real one in init/version-timestamp.c.
// init/Makefile builds both UTS_VERSION strings from one template, "#<build
// version> SMP ... <build timestamp>" cut to 64 bytes, but leaves the
// automatic build version and timestamp empty in the weak one unless
// KBUILD_BUILD_VERSION or KBUILD_BUILD_TIMESTAMP is set. So the real banner is
// the weak one with those fields filled in, never shorter: the extended version
// comes from the longest banner with the first match's release, and the later
// of equally long ones (equal when both are identical, or both cut to 64 bytes).
//
// Only the first maxBannerCandidates occurrences of "Linux version " are
// looked at. Reading stops at the first error, keeping any banner found before
// it (wrapped payloads are commonly followed by unrelated bytes), or when ctx
// is done, keeping nothing.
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
		// a match starting in the last bannerScanCarry bytes may be cut off; the
		// carry moves it to the front of the buffer to be matched whole next time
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

// bannerAt returns the release and the full banner for a linuxBannerPattern
// match in b, as slices of b.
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
