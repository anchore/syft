package kernel

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"hash/crc32"
	"io"
	"runtime"
	"strings"
	"sync"
	"testing"
	"testing/iotest"
	"time"

	"github.com/deitch/magic/pkg/magic"
	"github.com/mholt/archives"
	"github.com/pierrec/lz4/v4"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/ulikunitz/xz/lzma"

	"github.com/anchore/syft/syft/cpe"
	"github.com/anchore/syft/syft/pkg"
	"github.com/anchore/syft/syft/pkg/cataloger/generic"
)

// spec-level constants, encoded here independently of the implementation:
// the arm64 kernel image header carries the u32 magic 0x644d5241 ("ARM\x64")
// at offset 0x38 (see Documentation/arch/arm64/booting.rst in the kernel tree).
const arm64SpecMagicOffset = 0x38

var arm64SpecMagic = []byte{'A', 'R', 'M', 0x64}

// escapeCPEVersion mirrors the escaping createLinuxKernelCPEs applies when
// binding attributes to a formatted string (backslash before CPE punctuation).
func escapeCPEVersion(version string) string {
	const cpePunctuation = "-!\"#$%&'()+,./:;<=>@[]^`{|}~"
	var sb strings.Builder
	for _, c := range version {
		if strings.ContainsRune(cpePunctuation, c) {
			sb.WriteRune('\\')
		}
		sb.WriteRune(c)
	}
	return sb.String()
}

// arm64ImageBytes constructs a minimal synthetic arm64 kernel image: a header
// carrying the "ARM\x64" magic at offset 0x38 followed by a linux_banner-style
// version string embedded in the payload.
func arm64ImageBytes(banner string) []byte {
	b := make([]byte, 0x400)
	copy(b[arm64SpecMagicOffset:], arm64SpecMagic)
	b = append(b, "Linux version "+banner...)
	b = append(b, 0)
	return b
}

// zbootWrap mimics an EFI zboot binary: a PE32+-looking prefix (MZ magic,
// the zboot header of drivers/firmware/efi/libstub/zboot-header.S, e_lfanew,
// PE signature) with the compressed kernel image embedded at a non-zero
// offset, like Amazon Linux / RHEL arm64 vmlinuz files.
func zbootWrap(compressed []byte) []byte {
	const payloadOffset = 0x400
	prefix := make([]byte, payloadOffset)
	copy(prefix, []byte{'M', 'Z'})
	copy(prefix[0x04:], "zimg")
	binary.LittleEndian.PutUint32(prefix[0x08:], payloadOffset)
	binary.LittleEndian.PutUint32(prefix[0x0c:], uint32(len(compressed)))
	binary.LittleEndian.PutUint32(prefix[0x3c:], 0x80)
	copy(prefix[0x80:], []byte{'P', 'E', 0, 0})
	out := make([]byte, 0, len(prefix)+len(compressed)+4)
	out = append(out, prefix...)
	out = append(out, compressed...)
	// trailing junk after the stream must be tolerated (PE overlay data)
	return append(out, 0xde, 0xad, 0xbe, 0xef)
}

// x86BzImageBytes constructs a minimal synthetic x86 bzImage that deitch/magic
// recognizes as a Linux kernel, guarding that the x86 path still takes
// priority over the arm64 fallback.
func x86BzImageBytes(version string) []byte {
	b := make([]byte, 0x300)
	binary.LittleEndian.PutUint16(b[510:], 0xAA55) // boot_flag
	copy(b[514:], []byte("HdrS"))                  // header magic
	binary.LittleEndian.PutUint16(b[518:], 0x0202) // header version > 0x1ff
	binary.LittleEndian.PutUint16(b[526:], 0x40)   // version string offset (0x40 + 0x200 = 0x240)
	b[529] = 1                                     // loadflags: LOADED_HIGH => bzImage (not zImage)
	copy(b[0x240:], version)
	return b
}

func TestParseLinuxKernelFile_arm64(t *testing.T) {
	const amznBanner = "6.18.38-76.139.amzn2023.aarch64 (mockbuild@ip-10-0-48-196.ec2.internal) (gcc (GCC) 11.5.0 20240719 (Red Hat 11.5.0-5)) #1 SMP PREEMPT_DYNAMIC Thu Jan 15 11:03:06 UTC 2026"
	const ubuntuBanner = "7.0.0-1006-aws (buildd@bos03-arm64-012) (aarch64-linux-gnu-gcc-13 (Ubuntu 13.3.0-6ubuntu2~24.04.1) 13.3.0) #6-Ubuntu SMP Fri Jan 30 11:21:07 UTC 2026"

	tests := []struct {
		name    string
		data    []byte
		wantVer string
		wantExt string
	}{
		{
			name:    "raw arm64 image",
			data:    arm64ImageBytes(amznBanner),
			wantVer: "6.18.38-76.139.amzn2023.aarch64",
			wantExt: amznBanner,
		},
		{
			name:    "whole-file gzip stream (ubuntu arm64 vmlinuz)",
			data:    gzCompress(arm64ImageBytes(ubuntuBanner)),
			wantVer: "7.0.0-1006-aws",
			wantExt: ubuntuBanner,
		},
		{
			name:    "gzip payload inside efi zboot (amazon/rhel arm64 vmlinuz)",
			data:    zbootWrap(gzCompress(arm64ImageBytes(amznBanner))),
			wantVer: "6.18.38-76.139.amzn2023.aarch64",
			wantExt: amznBanner,
		},
		{
			name:    "zstd payload inside efi zboot",
			data:    zbootWrap(zstCompress(arm64ImageBytes(amznBanner))),
			wantVer: "6.18.38-76.139.amzn2023.aarch64",
			wantExt: amznBanner,
		},
		{
			name:    "xz payload inside efi zboot",
			data:    zbootWrap(xzCompress(arm64ImageBytes(amznBanner))),
			wantVer: "6.18.38-76.139.amzn2023.aarch64",
			wantExt: amznBanner,
		},
		{
			name:    "whole-file bzip2 stream (Image.bz2)",
			data:    bz2Compress(arm64ImageBytes(ubuntuBanner)),
			wantVer: "7.0.0-1006-aws",
			wantExt: ubuntuBanner,
		},
		{
			name:    "whole-file lz4 legacy frame (Image.lz4)",
			data:    lz4LegacyCompress(arm64ImageBytes(ubuntuBanner)),
			wantVer: "7.0.0-1006-aws",
			wantExt: ubuntuBanner,
		},
		{
			name:    "lz4 legacy with the image size the kernel appends (size_append)",
			data:    binary.LittleEndian.AppendUint32(lz4LegacyCompress(arm64ImageBytes(ubuntuBanner)), uint32(len(arm64ImageBytes(ubuntuBanner)))),
			wantVer: "7.0.0-1006-aws",
			wantExt: ubuntuBanner,
		},
		{
			// the real banner is only in the second frame, so it must be decoded too
			name:    "concatenated lz4 legacy frames",
			data:    append(lz4LegacyCompress(arm64ImageBytes("7.0.0-1006-aws (buildd@placeholder) # SMP")), lz4LegacyCompress([]byte("Linux version "+ubuntuBanner+"\x00"))...),
			wantVer: "7.0.0-1006-aws",
			wantExt: ubuntuBanner,
		},
		{
			name:    "lz4 legacy payload inside efi zboot",
			data:    zbootWrap(lz4LegacyCompress(arm64ImageBytes(amznBanner))),
			wantVer: "6.18.38-76.139.amzn2023.aarch64",
			wantExt: amznBanner,
		},
		{
			name:    "whole-file lzma stream (Image.lzma)",
			data:    lzmaCompress(arm64ImageBytes(ubuntuBanner)),
			wantVer: "7.0.0-1006-aws",
			wantExt: ubuntuBanner,
		},
		{
			name:    "lzma payload inside efi zboot",
			data:    zbootWrap(lzmaCompress(arm64ImageBytes(amznBanner))),
			wantVer: "6.18.38-76.139.amzn2023.aarch64",
			wantExt: amznBanner,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			reader := makeLocationReadCloser("/boot/vmlinuz-test.aarch64", tt.data)
			pkgs, rels, err := parseLinuxKernelFile(testContext(t), nil, &generic.Environment{}, reader)
			require.NoError(t, err)
			require.Len(t, pkgs, 1)
			assert.Empty(t, rels)

			p := pkgs[0]
			assert.Equal(t, "linux-kernel", p.Name)
			assert.Equal(t, tt.wantVer, p.Version)
			assert.Equal(t, pkg.LinuxKernelPkg, p.Type)
			assert.Equal(t, "pkg:generic/linux-kernel@"+tt.wantVer, p.PURL)
			// createLinuxKernelCPEs escapes CPE punctuation in the version (e.g.
			// "-" -> "\-"), so the expected CPE must use the escaped form — the raw
			// version with hyphens is not parseable as a formatted string.
			require.Len(t, p.CPEs, 1)
			assert.Equal(t, cpe.Must("cpe:2.3:o:linux:linux_kernel:"+escapeCPEVersion(tt.wantVer)+":*:*:*:*:*:*:*", cpe.NVDDictionaryLookupSource), p.CPEs[0])

			meta, ok := p.Metadata.(pkg.LinuxKernel)
			require.True(t, ok)
			assert.Equal(t, "arm64", meta.Architecture)
			assert.Equal(t, "Image", meta.Format)
			assert.Equal(t, tt.wantVer, meta.Version)
			assert.Equal(t, tt.wantExt, meta.ExtendedVersion)
		})
	}
}

func TestParseLinuxKernelFile_arm64_Negative(t *testing.T) {
	t.Run("garbage file", func(t *testing.T) {
		reader := makeLocationReadCloser("/boot/vmlinuz-test.aarch64", bytes.Repeat([]byte{0x5a}, 0x1000))
		pkgs, rels, err := parseLinuxKernelFile(testContext(t), nil, &generic.Environment{}, reader)
		require.NoError(t, err)
		assert.Empty(t, pkgs)
		assert.Empty(t, rels)
	})

	t.Run("arm64 image without version banner", func(t *testing.T) {
		b := make([]byte, 0x400)
		copy(b[arm64SpecMagicOffset:], arm64SpecMagic)
		reader := makeLocationReadCloser("/boot/vmlinuz-test.aarch64", b)
		pkgs, rels, err := parseLinuxKernelFile(testContext(t), nil, &generic.Environment{}, reader)
		require.NoError(t, err)
		assert.Empty(t, pkgs, "no version => no package (parity with the x86 empty-version rule)")
		assert.Empty(t, rels)
	})

	// files that deitch/magic cannot read at all surface the magic error —
	// this is pre-existing behavior that must be preserved
	t.Run("too small to identify", func(t *testing.T) {
		reader := makeLocationReadCloser("/boot/vmlinuz-test.aarch64", []byte{'A', 'R', 'M', 0x64})
		pkgs, _, err := parseLinuxKernelFile(testContext(t), nil, &generic.Environment{}, reader)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "unable to get magic type")
		assert.Empty(t, pkgs)
	})

	// whether this surfaces an error depends on what deitch/magic makes of
	// gzip, which isn't what this test is about: only that no kernel is found
	t.Run("gzip payload without arm64 magic", func(t *testing.T) {
		data := gzCompress(bytes.Repeat([]byte{0x42}, 0x1000))
		_, ok := parseARM64LinuxKernelImage(context.Background(), &countingUnionReader{Reader: bytes.NewReader(data)})
		assert.False(t, ok)
		pkgs, _, _ := parseLinuxKernelFile(testContext(t), nil, &generic.Environment{}, makeLocationReadCloser("/boot/vmlinuz-test.aarch64", data))
		assert.Empty(t, pkgs)
	})
}

// When magic recognizes a kernel but reports no version (as file(1) does for
// arm64 Images, and as deitch/magic may learn to), the arm64 parser still gets
// to look. The file here is both: magic sees an x86 boot header with no
// version string pointer, and it is also a raw arm64 Image with a banner.
func TestParseLinuxKernelFile_magicKernelWithoutVersionFallsBackToARM64(t *testing.T) {
	b := make([]byte, 0x400)
	copy(b[arm64SpecMagicOffset:], arm64SpecMagic)
	binary.LittleEndian.PutUint16(b[510:], 0xAA55) // x86 boot_flag
	copy(b[514:], []byte("HdrS"))                  // x86 header magic; the version pointer at 526 stays 0
	b = append(b, "Linux version 6.1.0-both (x@y) #1 SMP\x00"...)

	magicType, err := magic.GetType(bytes.NewReader(b))
	require.NoError(t, err)
	require.NotEmpty(t, magicType)
	require.Equal(t, linuxKernelMagicName, magicType[0], "magic types: %q", magicType)
	require.Empty(t, parseLinuxKernelMetadata(magicType).Version, "magic types: %q", magicType)

	reader := makeLocationReadCloser("/boot/vmlinuz-test", b)
	pkgs, _, err := parseLinuxKernelFile(testContext(t), nil, &generic.Environment{}, reader)
	require.NoError(t, err)
	require.Len(t, pkgs, 1)
	meta := pkgs[0].Metadata.(pkg.LinuxKernel)
	assert.Equal(t, "6.1.0-both", meta.Version)
	assert.Equal(t, "arm64", meta.Architecture)
}

func TestParseLinuxKernelFile_x86PathUnchanged(t *testing.T) {
	const version = "5.10.121-linuxkit (root@buildkitsandbox) #1 SMP Fri Dec 2 10:35:42 UTC 2022"
	reader := makeLocationReadCloser("/boot/vmlinuz-test.x86_64", x86BzImageBytes(version))

	pkgs, _, err := parseLinuxKernelFile(testContext(t), nil, &generic.Environment{}, reader)
	require.NoError(t, err)
	require.Len(t, pkgs, 1, "x86 bzImage must still be detected through the deitch/magic path")

	meta, ok := pkgs[0].Metadata.(pkg.LinuxKernel)
	require.True(t, ok)
	assert.Equal(t, "x86", meta.Architecture)
	assert.Equal(t, "bzImage", meta.Format)
	assert.Equal(t, "5.10.121-linuxkit", meta.Version)
	assert.Equal(t, version, meta.ExtendedVersion)
}

func TestIsARM64Image(t *testing.T) {
	img := arm64ImageBytes("1.2.3-test")
	assert.True(t, isARM64Image(img))
	assert.False(t, isARM64Image(nil))
	assert.False(t, isARM64Image(make([]byte, arm64ImageMagicOffset+4)))
	bad := bytes.Clone(img)
	bad[arm64ImageMagicOffset] = 'X'
	assert.False(t, isARM64Image(bad))
}

// countingUnionReader is a UnionReader over a byte slice that counts the bytes
// read through it.
type countingUnionReader struct {
	*bytes.Reader
	read int
}

func (r *countingUnionReader) Read(p []byte) (int, error) {
	n, err := r.Reader.Read(p)
	r.read += n
	return n, err
}

func (r *countingUnionReader) ReadAt(p []byte, off int64) (int, error) {
	n, err := r.Reader.ReadAt(p, off)
	r.read += n
	return n, err
}

func (r *countingUnionReader) Close() error { return nil }

func TestParseARM64LinuxKernelImage_readsOnlyTheHeaderOfOtherFiles(t *testing.T) {
	padding := bytes.Repeat([]byte{0}, 1<<20)
	tests := []struct {
		name     string
		data     []byte
		wantOK   bool
		fullRead bool
	}{
		{
			name: "ELF vmlinux with a banner",
			data: append(append([]byte("\x7fELF\x02\x01\x01"), padding...), "Linux version 6.1.0 (x@y) #1 SMP\x00"...),
		},
		{
			name: "junk named like a kernel",
			data: append([]byte("not a kernel"), padding...),
		},
		{
			name:     "raw arm64 image",
			data:     append(arm64ImageBytes("6.1.0 (x@y) #1 SMP"), padding...),
			wantOK:   true,
			fullRead: true,
		},
		{
			name:     "whole-file gzip",
			data:     gzCompress(append(arm64ImageBytes("6.1.0 (x@y) #1 SMP"), padding...)),
			wantOK:   true,
			fullRead: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := &countingUnionReader{Reader: bytes.NewReader(tt.data)}
			_, ok := parseARM64LinuxKernelImage(context.Background(), r)
			assert.Equal(t, tt.wantOK, ok)
			if tt.fullRead {
				assert.GreaterOrEqual(t, r.read, len(tt.data))
			} else {
				assert.LessOrEqual(t, r.read, arm64ImageHeaderSize)
			}
		})
	}
}

// mayHoldARM64Image must accept every header that candidateImageOffsets and scanARM64ImageAt can
// find an image behind, or the gate would hide kernels the rest of the code finds.
func TestMayHoldARM64Image(t *testing.T) {
	header := func(edit func([]byte)) []byte {
		b := make([]byte, arm64ImageHeaderSize)
		edit(b)
		return b
	}
	tests := []struct {
		name   string
		header []byte
		want   bool
	}{
		{"raw image", header(func(b []byte) { copy(b[arm64SpecMagicOffset:], arm64SpecMagic) }), true},
		{"zboot", header(func(b []byte) { copy(b, "MZ\x00\x00zimg") }), true},
		{"zboot magic without MZ", header(func(b []byte) { copy(b[4:], "zimg") }), true},
		{"PE", header(func(b []byte) { copy(b, "MZ") }), true},
		{"gzip", gzCompress([]byte("x"))[:10], true},
		{"zstd", zstCompress([]byte("x"))[:4], true},
		{"xz", xzCompress([]byte("x"))[:6], true},
		{"bzip2", []byte("BZh9"), true},
		{"lz4 legacy", lz4LegacyCompress([]byte("x"))[:4], true},
		{"lzma", lzmaCompress([]byte("x"))[:13], true},
		{"ELF", []byte("\x7fELF\x02\x01\x01\x00"), false},
		{"empty", nil, false},
		{"zeros", header(func([]byte) {}), false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, mayHoldARM64Image(tt.header))
		})
	}
	for _, format := range kernelCompressionFormats {
		assert.True(t, mayHoldARM64Image(format.magic), "every decoder's magic passes the gate: %x", format.magic)
	}
}

func parseLinuxVersionBanner(payload []byte) (version, extendedVersion string, ok bool) {
	return scanLinuxVersionBanner(context.Background(), bytes.NewReader(payload))
}

func TestParseLinuxVersionBanner(t *testing.T) {
	payload := append([]byte{1, 2, 3}, []byte("Linux version 6.1.21-1.25.amzn2023.aarch64 (mockbuild@host) #1 SMP Tue May 1 00:00:00 UTC 2023\x00trailing")...)
	version, extended, ok := parseLinuxVersionBanner(payload)
	require.True(t, ok)
	assert.Equal(t, "6.1.21-1.25.amzn2023.aarch64", version)
	assert.Equal(t, "6.1.21-1.25.amzn2023.aarch64 (mockbuild@host) #1 SMP Tue May 1 00:00:00 UTC 2023", extended)

	_, _, ok = parseLinuxVersionBanner([]byte("no banner here"))
	assert.False(t, ok)

	t.Run("stray text that is not a banner is skipped", func(t *testing.T) {
		for _, stray := range []string{
			"Linux version check failed\x00",        // no release
			"Linux version 6.1.0\x00",               // no " (" after the release
			"Linux version %s (%s) %s\x00",          // format string, not a release
			"echo Linux version v6.1 (unknown)\x00", // release must start with a digit
		} {
			got, _, ok := parseLinuxVersionBanner(append(append([]byte{}, payload...), stray...))
			require.True(t, ok, stray)
			assert.Equal(t, "6.1.21-1.25.amzn2023.aarch64", got, stray)
		}
	})

	t.Run("crafted banners are bounded", func(t *testing.T) {
		huge := append([]byte("Linux version 6.1.0 (x@y) #1 SMP "), bytes.Repeat([]byte("A"), 1<<20)...)
		got, extended, ok := parseLinuxVersionBanner(huge)
		require.True(t, ok)
		assert.Equal(t, "6.1.0", got)
		assert.LessOrEqual(t, len(extended), maxLinuxBannerLength)

		got, extended, ok = parseLinuxVersionBanner([]byte("Linux version 6.1.0 (x@y) #1 \x1b[31mSMP\x07\x00"))
		require.True(t, ok)
		assert.Equal(t, "6.1.0", got)
		assert.Equal(t, "6.1.0 (x@y) #1", extended, "stops at the first control character")

		_, _, ok = parseLinuxVersionBanner([]byte("Linux version \x1b[31m6.1.0\x1b[0m (x@y)\x00"))
		assert.False(t, ok, "control characters in the release")

		_, _, ok = parseLinuxVersionBanner([]byte("Linux version 6." + strings.Repeat("1", 100) + " (x@y)\x00"))
		assert.False(t, ok, "release longer than any real one")
	})

	t.Run("two-digit major version", func(t *testing.T) {
		got, _, ok := parseLinuxVersionBanner([]byte("Linux version 10.0.0-test (a@b) #1 SMP\x00"))
		require.True(t, ok)
		assert.Equal(t, "10.0.0-test", got)
	})
}

// Since v6.1, init/version.c emits a weak linux_banner with a placeholder build
// string ("# SMP"), and init/version-timestamp.c emits the real one. Both end up
// in the Image, placeholder first. The banners below are the two
// "Linux version " strings found in the decompressed Image of Amazon Linux 2023
// kernel-6.1.188-233.386.amzn2023.aarch64 (offsets 0xc200e8 and 0xd259e8).
func TestParseLinuxKernelFile_arm64_realBannerNotPlaceholder(t *testing.T) {
	const placeholder = "Linux version 6.1.188-233.386.amzn2023.aarch64 (mockbuild@ip-10-0-116-176) (gcc (GCC) 11.5.0 20240719 (Red Hat 11.5.0-5), GNU ld version 2.41-50.amzn2023.0.5) # SMP \n"
	const real = "6.1.188-233.386.amzn2023.aarch64 (mockbuild@ip-10-0-116-176) (gcc (GCC) 11.5.0 20240719 (Red Hat 11.5.0-5), GNU ld version 2.41-50.amzn2023.0.5) #1 SMP Fri Sep 25 01:46:44 UTC 2026"

	img := make([]byte, 0x400)
	copy(img[0x38:], []byte{'A', 'R', 'M', 0x64})
	img = append(img, placeholder...)
	img = append(img, make([]byte, 0x100)...)
	img = append(img, "Linux version "+real+"\n"...)

	reader := makeLocationReadCloser("/boot/vmlinuz-test.aarch64", gzCompress(img))
	pkgs, _, err := parseLinuxKernelFile(testContext(t), nil, &generic.Environment{}, reader)
	require.NoError(t, err)
	require.Len(t, pkgs, 1)
	meta := pkgs[0].Metadata.(pkg.LinuxKernel)
	assert.Equal(t, "6.1.188-233.386.amzn2023.aarch64", meta.Version)
	assert.Equal(t, real, meta.ExtendedVersion, "should report the real banner, not the v6.1+ placeholder")
}

// Since v6.1 an image holds a placeholder banner, built with the automatic
// build version and timestamp left empty, and the real one with them filled in.
// The real one is chosen by being the longer, whatever the order; the build
// strings below are from real arm64 Images (/proc/version form).
func TestScanLinuxVersionBanner_placeholderAndRealBanner(t *testing.T) {
	const prefix = "Linux version 6.8.0-71-generic (buildd@bos03-arm64-012) (gcc 13.3.0) "
	tests := []struct {
		name        string
		placeholder string
		real        string
	}{
		{
			name:        "no distro overrides (AL2023, Fedora, linuxkit)",
			placeholder: "# SMP ",
			real:        "#2 SMP Mon Oct 19 19:40:01 UTC 2026",
		},
		{
			name:        "build version set, timestamp automatic (Ubuntu)",
			placeholder: "#71-Ubuntu SMP PREEMPT_DYNAMIC  (Ubuntu 6.8.0-71.71-generic 6.8.12)",
			real:        "#71-Ubuntu SMP PREEMPT_DYNAMIC Tue Jul 22 16:44:45 UTC 2025 (Ubuntu 6.8.0-71.71-generic 6.8.12)",
		},
		{
			name:        "timestamp set, build version automatic (Debian)",
			placeholder: "# SMP Debian 6.12.107-1 (2026-08-29)",
			real:        "#1 SMP Debian 6.12.107-1 (2026-08-29)",
		},
		{
			name:        "both set (Alpine): identical banners",
			placeholder: "#1-Alpine SMP PREEMPT_DYNAMIC 2026-10-01 00:00:00",
			real:        "#1-Alpine SMP PREEMPT_DYNAMIC 2026-10-01 00:00:00",
		},
	}
	want := func(real string) string { return strings.TrimPrefix(prefix, "Linux version ") + real }
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			for _, order := range []struct {
				name    string
				payload string
			}{
				{"placeholder first", prefix + tt.placeholder + "\n" + prefix + tt.real + "\n"},
				{"real first", prefix + tt.real + "\n" + prefix + tt.placeholder + "\n"},
			} {
				version, extended, ok := scanLinuxVersionBanner(context.Background(), strings.NewReader(order.payload))
				require.True(t, ok, order.name)
				assert.Equal(t, "6.8.0-71-generic", version, order.name)
				assert.Equal(t, strings.TrimSpace(want(tt.real)), extended, order.name)
			}
		})
	}

	t.Run("only a placeholder", func(t *testing.T) {
		_, extended, ok := scanLinuxVersionBanner(context.Background(), strings.NewReader(prefix+"# SMP \n"))
		require.True(t, ok)
		assert.Equal(t, strings.TrimSpace(want("# SMP")), extended)
	})
}

// Text after the real banner, such as a built-in initramfs, can hold another
// "Linux version X (" string. The release comes from the first banner, as
// ukify and mkinitcpio take it, and the extended version from the last banner
// with that release, so a stray banner can't change either.
func TestScanLinuxVersionBanner_strayBannerAfterTheRealOne(t *testing.T) {
	const placeholder = "Linux version 6.12.0-real (builder@host) (gcc 14.2.0) # SMP \n"
	const real = "6.12.0-real (builder@host) (gcc 14.2.0) #1 SMP PREEMPT Mon Jan 1 00:00:00 UTC 2026"
	const stray = "Linux version 4.19.0-initramfs (someone@else) #1 SMP\n"
	tests := []struct {
		name    string
		payload string
		wantExt string
	}{
		{"one banner, then a stray", "Linux version " + real + "\n" + stray, real},
		{"placeholder and real banner, then a stray", placeholder + "Linux version " + real + "\n" + stray, real},
		{"stray between placeholder and real banner", placeholder + stray + "Linux version " + real + "\n", real},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			version, extended, ok := scanLinuxVersionBanner(context.Background(), strings.NewReader(tt.payload))
			require.True(t, ok)
			assert.Equal(t, "6.12.0-real", version)
			assert.Equal(t, tt.wantExt, extended)
		})
	}

	t.Run("in a decoded image, across chunks", func(t *testing.T) {
		img := arm64ImageBytes(real)
		img = append(img, make([]byte, 2*bannerScanChunkSize)...)
		img = append(img, stray...)
		reader := makeLocationReadCloser("/boot/vmlinuz-test.aarch64", gzCompress(img))
		pkgs, _, err := parseLinuxKernelFile(testContext(t), nil, &generic.Environment{}, reader)
		require.NoError(t, err)
		require.Len(t, pkgs, 1)
		meta := pkgs[0].Metadata.(pkg.LinuxKernel)
		assert.Equal(t, "6.12.0-real", meta.Version)
		assert.Equal(t, real, meta.ExtendedVersion)
	})
}

// arm64ImageWithBanners builds a synthetic arm64 image whose payload holds
// each banner in turn, NUL-terminated like linux_banner.
func arm64ImageWithBanners(banners ...string) []byte {
	b := make([]byte, 0x400)
	copy(b[arm64SpecMagicOffset:], arm64SpecMagic)
	for _, banner := range banners {
		b = append(b, "Linux version "+banner+"\n"...)
		b = append(b, 0)
	}
	return b
}

// The extended version is the longest banner whose release matches the first
// one. These cases pin down both sides of that rule.
func TestParseLinuxKernelFile_arm64_longestBannerHeuristic(t *testing.T) {
	const bannerA = "6.12.0-a (builder@host) (gcc 14.2.0) #1 SMP PREEMPT Mon Jan 1 00:00:00 UTC 2026"
	// a well-formed banner for a different release, longer than bannerA
	const bannerB = "6.13.0-b (someone@else.example.com) (gcc (GCC) 15.1.0, GNU ld 2.44) #1 SMP PREEMPT_DYNAMIC Tue Feb 2 00:00:00 UTC 2027"
	require.Greater(t, len(bannerB), len(bannerA))

	tests := []struct {
		name    string
		banners []string
	}{
		// with KBUILD_BUILD_VERSION and KBUILD_BUILD_TIMESTAMP both set,
		// init/Makefile builds the weak and real UTS_VERSION the same, so
		// the image holds two identical banners
		{"identical banners", []string{bannerA, bannerA}},
		// the release-equality check keeps a longer banner for another
		// release from winning
		{"later longer banner with a different release", []string{bannerA, bannerB}},
	}
	wraps := []struct {
		name string
		wrap func([]byte) []byte
	}{
		{"raw", func(b []byte) []byte { return b }},
		{"gzip", gzCompress},
	}
	for _, tt := range tests {
		for _, w := range wraps {
			t.Run(tt.name+"/"+w.name, func(t *testing.T) {
				reader := makeLocationReadCloser("/boot/vmlinuz-test.aarch64", w.wrap(arm64ImageWithBanners(tt.banners...)))
				pkgs, _, err := parseLinuxKernelFile(testContext(t), nil, &generic.Environment{}, reader)
				require.NoError(t, err)
				require.Len(t, pkgs, 1)
				meta := pkgs[0].Metadata.(pkg.LinuxKernel)
				assert.Equal(t, "6.12.0-a", meta.Version)
				assert.Equal(t, bannerA, meta.ExtendedVersion)
			})
		}
	}
}

// The CPE version is not escaped by createLinuxKernelCPEs; a raw hyphenated
// version is a valid formatted string (see also cataloger_test.go).
func TestParseLinuxKernelFile_arm64_cpeUsesRawVersion(t *testing.T) {
	img := make([]byte, 0x400)
	copy(img[0x38:], []byte{'A', 'R', 'M', 0x64})
	img = append(img, "Linux version 6.18.38-76.139.amzn2023.aarch64 (x@y) #1 SMP\x00"...)

	reader := makeLocationReadCloser("/boot/vmlinuz-test.aarch64", img)
	pkgs, _, err := parseLinuxKernelFile(testContext(t), nil, &generic.Environment{}, reader)
	require.NoError(t, err)
	require.Len(t, pkgs, 1)
	assert.Equal(t, cpe.Must("cpe:2.3:o:linux:linux_kernel:6.18.38-76.139.amzn2023.aarch64:*:*:*:*:*:*:*", cpe.NVDDictionaryLookupSource), pkgs[0].CPEs[0])
}

// A small file of crafted content matching a kernel glob must not stall the scan.
func TestParseLinuxKernelFile_craftedInputIsBounded(t *testing.T) {
	member := gzCompress(make([]byte, 64<<10))
	tests := []struct {
		name string
		data []byte
	}{
		{"256KB of concatenated gzip members", bytes.Repeat(member, (256<<10)/len(member))},
		{"256KB of repeated bzip2 magic", bytes.Repeat([]byte("BZh9"), (256<<10)/4)},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			done := make(chan struct{})
			go func() {
				defer close(done)
				reader := makeLocationReadCloser("/boot/kernel-data", tt.data)
				_, _, _ = parseLinuxKernelFile(testContext(t), nil, &generic.Environment{}, reader)
			}()
			select {
			case <-done:
			case <-time.After(2 * time.Second):
				t.Fatalf("parsing a %d byte file took over 2s", len(tt.data))
			}
		})
	}
}

// xzWithDictCode returns a one-byte xz stream whose LZMA2 filter declares the
// given dictionary size code (40 = 4GiB-1), with the block header CRC fixed up.
func xzWithDictCode(t *testing.T, code byte) []byte {
	t.Helper()
	b := xzCompress([]byte("x"))
	const blockStart = 12 // after the stream header
	hdrLen := (int(b[blockStart]) + 1) * 4
	hdr := b[blockStart : blockStart+hdrLen]
	i := bytes.Index(hdr, []byte{0x21, 0x01}) // LZMA2 filter ID, props size
	require.Positive(t, i)
	hdr[i+2] = code
	binary.LittleEndian.PutUint32(hdr[hdrLen-4:], crc32.ChecksumIEEE(hdr[:hdrLen-4]))
	return b
}

func bz2Compress(data []byte) []byte {
	var buf bytes.Buffer
	w, _ := archives.Bz2{}.OpenWriter(&buf)
	_, _ = w.Write(data)
	_ = w.Close()
	return buf.Bytes()
}

// lz4LegacyCompress writes the legacy lz4 frame the kernel's "lz4 -l" produces.
func lz4LegacyCompress(data []byte) []byte {
	var buf bytes.Buffer
	w := lz4.NewWriter(&buf)
	_ = w.Apply(lz4.LegacyOption(true))
	_, _ = w.Write(data)
	_ = w.Close()
	return buf.Bytes()
}

func lzmaCompress(data []byte) []byte {
	var buf bytes.Buffer
	w, _ := lzma.NewWriter(&buf)
	_, _ = w.Write(data)
	_ = w.Close()
	return buf.Bytes()
}

// peakHeapDuring returns how far the heap grew above its starting size while f
// ran, sampled every millisecond. It measures what is resident (live data and
// garbage not yet collected), not total allocation: a decoder that allocates a
// fresh buffer per block churns but holds only a block or two at a time. The
// kernel package's tests don't run in parallel, so other tests don't add to it.
func peakHeapDuring(f func()) uint64 {
	runtime.GC()
	var m runtime.MemStats
	runtime.ReadMemStats(&m)
	base, peak := m.HeapAlloc, m.HeapAlloc
	done := make(chan struct{})
	sampled := make(chan struct{})
	go func() {
		defer close(sampled)
		ticker := time.NewTicker(time.Millisecond)
		defer ticker.Stop()
		for {
			var m runtime.MemStats
			runtime.ReadMemStats(&m)
			peak = max(peak, m.HeapAlloc)
			select {
			case <-done:
				return
			case <-ticker.C:
			}
		}
	}()
	f()
	close(done)
	<-sampled
	runtime.ReadMemStats(&m)
	return max(peak, m.HeapAlloc) - base
}

// A banner may straddle the chunks the decoded image is scanned in; it must be
// found whole wherever it falls, and the last banner must win across chunks.
func TestScanLinuxVersionBanner_acrossChunks(t *testing.T) {
	const banner = "Linux version 6.12.0-test (builder@host) (gcc 14.2.0) #1 SMP PREEMPT Mon Jan 1 00:00:00 UTC 2026\n"
	const want = "6.12.0-test (builder@host) (gcc 14.2.0) #1 SMP PREEMPT Mon Jan 1 00:00:00 UTC 2026"
	boundaries := []int{bannerScanChunkSize, bannerScanChunkSize + bannerScanCarry, 2*bannerScanChunkSize + bannerScanCarry}
	for _, boundary := range boundaries {
		for _, shift := range []int{-len(banner) - 1, -len(banner), -60, -14, -13, -1, 0, 1, 14} {
			at := boundary + shift
			data := make([]byte, at+len(banner)+16)
			copy(data[at:], banner)
			version, extended, ok := scanLinuxVersionBanner(context.Background(), bytes.NewReader(data))
			require.True(t, ok, "banner at %d", at)
			assert.Equal(t, "6.12.0-test", version, "banner at %d", at)
			assert.Equal(t, want, extended, "banner at %d", at)
		}
	}

	t.Run("last banner wins across chunks", func(t *testing.T) {
		data := make([]byte, 3*bannerScanChunkSize)
		copy(data[100:], "Linux version 6.12.0-test (builder@host) # SMP \n")
		copy(data[2*bannerScanChunkSize+5:], banner)
		_, extended, ok := scanLinuxVersionBanner(context.Background(), bytes.NewReader(data))
		require.True(t, ok)
		assert.Equal(t, want, extended)
	})

	t.Run("a banner just ahead of a read error is kept", func(t *testing.T) {
		r := io.MultiReader(bytes.NewReader([]byte(banner)), iotest.ErrReader(errors.New("corrupt stream")))
		_, extended, ok := scanLinuxVersionBanner(context.Background(), r)
		require.True(t, ok)
		assert.Equal(t, want, extended)
	})
}

// bigARM64Image is an arm64 image with size bytes of zeros between the header
// and the banner, so the banner is only found by scanning all of it.
func bigARM64Image(size int) []byte {
	img := make([]byte, size)
	copy(img[arm64SpecMagicOffset:], arm64SpecMagic)
	return append(img, "Linux version 6.12.0-big (x@y) #1 SMP\n"...)
}

// concatenatedARM64Image returns a compressed arm64 image of about size bytes
// that ends with a version banner. It compresses a 1 MiB member once and
// repeats it, which is far cheaper than compressing the whole image (each of
// these formats decodes concatenated streams as one).
func concatenatedARM64Image(compress func([]byte) []byte, size int) []byte {
	const member = 1 << 20
	first := make([]byte, member)
	copy(first[arm64SpecMagicOffset:], arm64SpecMagic)
	out := compress(first)
	zeros := compress(make([]byte, member))
	for i := member; i < size; i += member {
		out = append(out, zeros...)
	}
	return append(out, compress([]byte("Linux version 6.12.0-big (x@y) #1 SMP\n"))...)
}

// Decoded output must be streamed, not buffered, whatever the image is wrapped
// in. The test scans a small and a large image in each format and compares how
// much the heap grew. Fixed costs, such as a decoder's window or dictionary
// (about 9 MiB for zstd, xz and lzma), cancel out, so the difference is what
// grows with the image: near zero when streaming, and at least the extra
// image size when buffering.
func TestParseLinuxKernelFile_arm64_memoryIsBounded(t *testing.T) {
	const small, large = 1 << 20, 8 << 20
	tests := []struct {
		name  string
		build func(size int) []byte
	}{
		{"raw", bigARM64Image},
		{"gzip", func(size int) []byte { return concatenatedARM64Image(gzCompress, size) }},
		{"zstd in zboot", func(size int) []byte { return zbootWrap(zstCompress(bigARM64Image(size))) }},
		{"xz", func(size int) []byte { return concatenatedARM64Image(xzCompress, size) }},
		{"bzip2", func(size int) []byte { return concatenatedARM64Image(bz2Compress, size) }},
		{"lz4 legacy", func(size int) []byte { return concatenatedARM64Image(lz4LegacyCompress, size) }},
		// lzma can't be concatenated, so the whole image is compressed
		{"lzma", func(size int) []byte { return lzmaCompress(bigARM64Image(size)) }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			grown := func(size int) uint64 {
				data := tt.build(size)
				// call the arm64 parser on a reader over the fixture: going
				// through parseLinuxKernelFile would count the in-memory copy
				// GetUnionReader makes of a test reader, which real
				// (file-backed) readers don't need
				var p pkg.LinuxKernel
				var ok bool
				g := peakHeapDuring(func() {
					p, ok = parseARM64LinuxKernelImage(context.Background(), &countingUnionReader{Reader: bytes.NewReader(data)})
				})
				require.True(t, ok, "the banner after %d MiB is found", size>>20)
				require.Equal(t, "6.12.0-big", p.Version)
				return g
			}
			grownSmall, grownLarge := grown(small), grown(large)
			diff := int64(grownLarge) - int64(grownSmall)
			assert.Less(t, diff, int64(large-small)/2, "heap grew %d KiB more for a %d MiB image than a %d MiB one", diff>>10, large>>20, small>>20)
		})
	}
}

// zstdWithWindowLog returns a zstd frame whose header declares a 2^windowLog
// byte window, holding one raw block with an arm64 image header.
func zstdWithWindowLog(windowLog byte) []byte {
	frame := []byte{0x28, 0xb5, 0x2f, 0xfd, 0x00, (windowLog - 10) << 3}
	header := make([]byte, arm64ImageHeaderSize)
	copy(header[arm64SpecMagicOffset:], arm64SpecMagic)
	blockHeader := uint32(len(header))<<3 | 1 // raw block, last in the frame
	frame = append(frame, byte(blockHeader), byte(blockHeader>>8), byte(blockHeader>>16))
	return append(frame, header...)
}

// Headers declaring a huge dictionary or window must be refused before the
// decoder allocates it, and a decompression bomb that isn't a kernel must stop
// after its first header's worth of output.
func TestParseLinuxKernelFile_craftedHeadersAreRefusedBeforeAllocating(t *testing.T) {
	lzmaHuge := lzmaCompress(arm64ImageBytes("6.1.0 (x@y)"))
	binary.LittleEndian.PutUint32(lzmaHuge[1:], 1<<30) // 1 GiB dictionary
	tests := []struct {
		name string
		data []byte
	}{
		{"xz declaring a 4 GiB dictionary", xzWithDictCode(t, 40)},
		{"lzma declaring a 1 GiB dictionary", lzmaHuge},
		{"zstd declaring a 2 GiB window", zstdWithWindowLog(31)},
		{"zstd declaring a 256 MiB window", zstdWithWindowLog(28)},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var pkgs []pkg.Package
			grown := peakHeapDuring(func() {
				reader := makeLocationReadCloser("/boot/kernel-crafted", tt.data)
				pkgs, _, _ = parseLinuxKernelFile(testContext(t), nil, &generic.Environment{}, reader)
			})
			assert.Empty(t, pkgs)
			assert.Less(t, grown, uint64(16<<20), "heap grew %d MiB", grown>>20)
		})
	}

	// checking the header first saves decoding time, not memory: the decoder
	// is already open, so count its output rather than the heap
	t.Run("gzip bomb that isn't a kernel", func(t *testing.T) {
		rc, err := archives.Gz{}.OpenReader(bytes.NewReader(gzCompress(make([]byte, 64<<20))))
		require.NoError(t, err)
		defer rc.Close()
		decoded := &countingReader{r: rc}
		_, _, isImage, _ := scanARM64Image(context.Background(), decoded, maxARM64KernelDecompressedSize)
		assert.False(t, isImage)
		assert.LessOrEqual(t, decoded.n, int64(arm64ImageHeaderSize), "decoded %d bytes", decoded.n)
	})

	t.Run("zstd within the window limit still decodes", func(t *testing.T) {
		header := zstdWithWindowLog(27) // 128 MiB, what the kernel's zstd -22 uses
		_, _, isImage, _ := scanARM64ImageAt(context.Background(), bytes.NewReader(header), 0, int64(len(header)))
		assert.True(t, isImage)
	})
}

// countingReader counts the bytes read through it.
type countingReader struct {
	r io.Reader
	n int64
}

func (c *countingReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += int64(n)
	return n, err
}

// A bomb that fakes the arm64 header is decoded up to the output cap and no
// further. The cap is a parameter, so a small one keeps this cheap.
func TestScanARM64Image_decodedOutputStopsAtTheCap(t *testing.T) {
	// the image is well past the cap plus the one chunk of slack a scan may
	// read beyond it
	const limit = 256 << 10
	img := make([]byte, 16*limit)
	copy(img[arm64SpecMagicOffset:], arm64SpecMagic)
	tests := []struct {
		name string
		data []byte
	}{
		{"raw", img},
		{"gzip", gzCompress(img)},
		{"zstd", zstCompress(img)},
		{"xz", xzCompress(img)},
		{"bzip2", bz2Compress(img)},
		{"lz4 legacy", lz4LegacyCompress(img)},
		{"lzma", lzmaCompress(img)},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var r io.Reader = bytes.NewReader(tt.data)
			if format, ok := compressionFormatOf(tt.data); ok {
				rc, err := format.open(r)
				require.NoError(t, err)
				defer rc.Close()
				r = rc
			}
			decoded := &countingReader{r: r}
			_, _, isImage, _ := scanARM64Image(context.Background(), decoded, limit)
			assert.True(t, isImage)
			assert.GreaterOrEqual(t, decoded.n, int64(limit), "the scan reads up to the cap")
			assert.LessOrEqual(t, decoded.n, int64(limit+bannerScanChunkSize+bannerScanCarry), "decoded %d bytes past a %d byte cap", decoded.n, limit)
		})
	}
}

// Compressed input that decodes to nothing (here, empty gzip members after a
// valid arm64 header) is read up to the input cap and no further.
func TestScanARM64ImageAt_compressedInputStopsAtTheCap(t *testing.T) {
	const limit = 16 << 10
	header := make([]byte, arm64ImageHeaderSize)
	copy(header[arm64SpecMagicOffset:], arm64SpecMagic)
	data := gzCompress(header)
	empty := gzCompress(nil)
	for len(data) < 64*limit {
		data = append(data, empty...)
	}
	r := &countingUnionReader{Reader: bytes.NewReader(data)}
	_, _, isImage, _ := scanARM64ImageAtWithLimits(context.Background(), r, 0, int64(len(data)), limit, maxARM64KernelDecompressedSize)
	assert.True(t, isImage)
	// the format sniff reads one header before the capped stream starts
	assert.LessOrEqual(t, r.read, limit+arm64ImageHeaderSize, "read %d of %d compressed bytes past a %d byte cap", r.read, len(data), limit)
}

// peWithSection builds a minimal PE image: a DOS header, the PE signature, a
// COFF header, and one section, named name, holding data. A non-zero
// numberOfSymbols declares a COFF symbol table of that many 18-byte entries,
// of zeros, after the section.
func peWithSection(name string, data []byte, numberOfSymbols uint32) []byte {
	const coffOffset = 0x40
	const sectionTable = coffOffset + 24 // no optional header
	const dataOffset = 0x200
	b := make([]byte, dataOffset)
	copy(b, "MZ")
	binary.LittleEndian.PutUint32(b[0x3c:], coffOffset)
	copy(b[coffOffset:], "PE\x00\x00")
	binary.LittleEndian.PutUint16(b[coffOffset+4:], 0xaa64) // Machine: arm64
	binary.LittleEndian.PutUint16(b[coffOffset+6:], 1)      // NumberOfSections
	if numberOfSymbols > 0 {
		binary.LittleEndian.PutUint32(b[coffOffset+12:], uint32(dataOffset+len(data))) // PointerToSymbolTable
		binary.LittleEndian.PutUint32(b[coffOffset+16:], numberOfSymbols)
	}
	copy(b[sectionTable:], name)
	binary.LittleEndian.PutUint32(b[sectionTable+8:], uint32(len(data)))  // VirtualSize
	binary.LittleEndian.PutUint32(b[sectionTable+16:], uint32(len(data))) // SizeOfRawData
	binary.LittleEndian.PutUint32(b[sectionTable+20:], dataOffset)        // PointerToRawData
	b = append(b, data...)
	return append(b, make([]byte, 18*int(numberOfSymbols)+4)...) // and an empty string table
}

// A UKI (or Ubuntu's stubble) carries the kernel in its .linux section: a raw
// Image, a compressed one, or a zboot image. The section is found by walking
// the section table, without reading the symbol table: debug/pe holds several
// times its size, which a crafted file controls.
func TestParseARM64LinuxKernelImage_peLinuxSection(t *testing.T) {
	img := arm64ImageBytes("6.8.0-uki (x@y) #1 SMP")
	tests := []struct {
		name   string
		data   []byte
		wantOK bool
	}{
		{"raw Image in .linux", peWithSection(".linux", img, 0), true},
		{"gzip Image in .linux", peWithSection(".linux", gzCompress(img), 0), true},
		{"zboot in .linux", peWithSection(".linux", zbootWrap(zstCompress(img)), 0), true},
		{"with a 16 MiB symbol table", peWithSection(".linux", gzCompress(img), (16<<20)/18), true},
		{"kernel in another section", peWithSection(".text", gzCompress(img), 0), false},
		{"empty .linux", peWithSection(".linux", nil, 0), false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var p pkg.LinuxKernel
			var ok bool
			grown := peakHeapDuring(func() {
				p, ok = parseARM64LinuxKernelImage(context.Background(), &countingUnionReader{Reader: bytes.NewReader(tt.data)})
			})
			require.Equal(t, tt.wantOK, ok)
			if ok {
				assert.Equal(t, "6.8.0-uki", p.Version)
			}
			assert.Less(t, grown, uint64(8<<20), "heap grew %d MiB", grown>>20)
		})
	}

}

// failingReaderAt fails the test on any read.
type failingReaderAt struct{ t *testing.T }

func (r failingReaderAt) ReadAt([]byte, int64) (int, error) {
	r.t.Fatal("read before the first candidate was tried")
	return 0, nil
}

// Offsets are worked out lazily: a raw Image starts with "MZ" for its EFI stub,
// and must not be parsed as a PE before offset 0 has been tried.
func TestCandidateImageOffsets_areLazy(t *testing.T) {
	for offset := range candidateImageOffsets(failingReaderAt{t}, 1<<20) {
		assert.Zero(t, offset)
		break
	}
}

// Decoded output packed with banners, or with "Linux version " text that
// doesn't match, decodes from a tiny file. Each occurrence costs a match
// attempt and, if it matches, an allocation, so only the first
// maxBannerCandidates are looked at; without that bound, these took seconds
// and gigabytes each.
func TestParseARM64LinuxKernelImage_denseBannersAreBounded(t *testing.T) {
	const size = 64 << 20
	header := make([]byte, arm64ImageHeaderSize)
	copy(header[arm64SpecMagicOffset:], arm64SpecMagic)
	tests := []struct {
		name    string
		fill    string
		wantVer string
	}{
		{"banners", "Linux version 6.1.0-dense (x@y) #1 SMP\x00", "6.1.0-dense"},
		{"near-misses", "Linux version 6.1.0-" + strings.Repeat("a", 80), ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			data := zstCompress(append(header, bytes.Repeat([]byte(tt.fill), size/len(tt.fill))...))
			var before, after runtime.MemStats
			runtime.ReadMemStats(&before)
			start := time.Now()
			p, ok := parseARM64LinuxKernelImage(context.Background(), &countingUnionReader{Reader: bytes.NewReader(data)})
			elapsed := time.Since(start)
			runtime.ReadMemStats(&after)
			allocated := after.TotalAlloc - before.TotalAlloc
			t.Logf("%d KiB input: %v, %d MiB allocated", len(data)>>10, elapsed, allocated>>20)
			assert.Equal(t, tt.wantVer != "", ok)
			assert.Equal(t, tt.wantVer, p.Version)
			assert.Less(t, allocated, uint64(32<<20))
			assert.Less(t, elapsed, 2*time.Second)
		})
	}

	t.Run("the real banner is found after a few stray ones, not after many", func(t *testing.T) {
		stray := strings.Repeat("Linux version 6.1.0-stray\x00", maxBannerCandidates-1)
		real := "Linux version 6.1.0-real (x@y) #1 SMP\x00"
		version, _, ok := scanLinuxVersionBanner(context.Background(), strings.NewReader(stray+real))
		assert.True(t, ok)
		assert.Equal(t, "6.1.0-real", version)
		_, _, ok = scanLinuxVersionBanner(context.Background(), strings.NewReader("Linux version 6.1.0-stray\x00"+stray+real))
		assert.False(t, ok)
	})
}

// A small legacy lz4 file must cost about its own size, whatever its block
// headers declare: the decoder's buffers grow to the bytes actually read.
func TestOpenLz4Legacy_buffersFollowTheInput(t *testing.T) {
	block := func(declared uint32, body int) []byte {
		data := append([]byte{}, lz4LegacyMagic...)
		data = binary.LittleEndian.AppendUint32(data, declared)
		return append(data, make([]byte, body)...)
	}
	tests := []struct {
		name string
		data []byte
	}{
		{"declaring the largest block, holding 16 bytes", block(uint32(lz4.CompressBlockBound(lz4LegacyBlockSize)), 16)},
		{"a whole 16 byte block", block(16, 16)},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var before, after runtime.MemStats
			runtime.ReadMemStats(&before)
			_, _, isImage, _ := scanARM64ImageAt(context.Background(), bytes.NewReader(tt.data), 0, int64(len(tt.data)))
			runtime.ReadMemStats(&after)
			assert.False(t, isImage)
			assert.Less(t, after.TotalAlloc-before.TotalAlloc, uint64(1<<20))
		})
	}
}

// With every slot taken, raw images and the small-window formats are still
// scanned, while zstd, xz and lzma wait for a slot and give up when ctx is done.
func TestScanARM64ImageAt_largeWindowScansTakeASlot(t *testing.T) {
	for range cap(compressedScans) {
		compressedScans <- struct{}{}
	}
	defer func() {
		for range cap(compressedScans) {
			<-compressedScans
		}
	}()
	img := arm64ImageBytes("6.1.0 (x@y) #1 SMP")

	for _, tt := range []struct {
		name string
		data []byte
	}{
		{"raw", img},
		{"gzip", gzCompress(img)},
		{"bzip2", bz2Compress(img)},
		{"lz4 legacy", lz4LegacyCompress(img)},
	} {
		t.Run(tt.name+" is scanned", func(t *testing.T) {
			// a scan that wrongly waits for a slot gives up at the deadline
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			_, _, isImage, found := scanARM64ImageAt(ctx, bytes.NewReader(tt.data), 0, int64(len(tt.data)))
			assert.True(t, isImage && found)
		})
	}

	for _, tt := range []struct {
		name string
		data []byte
	}{
		{"zstd", zstCompress(img)},
		{"xz", xzCompress(img)},
		{"lzma", lzmaCompress(img)},
	} {
		t.Run(tt.name+" waits for a slot", func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			returned := make(chan bool)
			go func() {
				_, _, isImage, _ := scanARM64ImageAt(ctx, bytes.NewReader(tt.data), 0, int64(len(tt.data)))
				returned <- isImage
			}()
			select {
			case <-returned:
				t.Fatal("scanned while every slot was taken")
			case <-time.After(50 * time.Millisecond):
			}
			cancel()
			assert.False(t, <-returned, "a scan waiting for a slot gives up when ctx is done")
		})
	}
}

// Many small crafted zstd files scanned at once (the cataloger parses files
// in parallel) each make their decoder allocate a 128 MiB window; the slots
// bound how many are held at once. Without them, this held 4 GiB.
func TestParseARM64LinuxKernelImage_parallelWindowsAreBounded(t *testing.T) {
	if testing.Short() {
		t.Skip("allocates several 128 MiB windows")
	}
	data := zstdWithWindowLog(27)
	grown := peakHeapDuring(func() {
		var wg sync.WaitGroup
		for range 32 {
			wg.Go(func() {
				_, _ = parseARM64LinuxKernelImage(context.Background(), &countingUnionReader{Reader: bytes.NewReader(data)})
			})
		}
		wg.Wait()
	})
	t.Logf("heap grew %d MiB", grown>>20)
	// the windows in use plus ones not yet collected
	assert.Less(t, grown, uint64(1536<<20))
}

// A done ctx stops the scan between chunks: a slow decoder (lzma can take tens
// of seconds to produce the 256 MiB cap) can't hold up a cancelled catalog.
func TestScanLinuxVersionBanner_stopsWhenCtxIsDone(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	r := &countingUnionReader{Reader: bytes.NewReader(bigARM64Image(64 << 20))}
	cancelAfterFirstChunk := readFunc(func(p []byte) (int, error) {
		if r.read > 0 {
			cancel()
		}
		return r.Read(p)
	})
	_, _, ok := scanLinuxVersionBanner(ctx, cancelAfterFirstChunk)
	assert.False(t, ok)
	assert.LessOrEqual(t, r.read, 2*(bannerScanChunkSize+bannerScanCarry))
}

type readFunc func([]byte) (int, error)

func (f readFunc) Read(p []byte) (int, error) { return f(p) }
