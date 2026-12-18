package archive

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"io/fs"
	"math/rand"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/mholt/archives"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	stereoscopeFile "github.com/anchore/stereoscope/pkg/file"
	"github.com/anchore/syft/syft/file"
)

var sampleFiles = map[string]string{
	"file1.txt":     "content1",
	"dir/file2.txt": "content2",
}

func Test_identifyFormat(t *testing.T) {
	ctx := context.Background()
	launcher := append([]byte("#!/bin/bash\nexec java -jar \"$0\" \"$@\"\nexit 0\n"), zipBytes(t, sampleFiles)...)

	tests := []struct {
		name        string
		data        []byte
		want        archives.Extractor
		unsupported bool
	}{
		{"test.zip", zipBytes(t, sampleFiles), archives.Zip{}, false},
		{"test.tar.gz", tarGzBytes(t, sampleFiles), archives.CompressedArchive{}, false},
		{"plain.txt", []byte("just text"), nil, false},
		// identified by mholt, but not opened until their decoders are deliberately supported
		{"test.7z", []byte("7z\xbc\xaf\x27\x1c\x00\x04"), nil, true},
		{"test.rar", []byte("Rar!\x1a\x07\x01\x00"), nil, true},
		// a bare compression format holds one stream, not files
		{"page.1.gz", gzBytes(t, "a man page"), nil, false},
		// a java resource adapter archive is a zip that shares rar's extension
		{"adapter.rar", zipBytes(t, sampleFiles), archives.Zip{}, false},
		// the name can be claimed by identification, so the probe alone must not admit prose
		{"app.jar", []byte("plain text, no central directory anywhere in it"), nil, false},
		{"bundle", []byte("plain text, no central directory anywhere in it"), nil, false},
		// content sniffing types this as a shell script; only its tail says zip
		{"app.jar", launcher, archives.Zip{}, false},
	}
	for _, tt := range tests {
		t.Run(fmt.Sprintf("%s/%d bytes", tt.name, len(tt.data)), func(t *testing.T) {
			got, err := identifyFormat(ctx, tt.name, bytes.NewReader(tt.data))
			if tt.unsupported {
				assert.ErrorIs(t, err, ErrUnsupportedFormat)
			} else {
				assert.NoError(t, err)
			}
			if tt.want == nil {
				assert.Nil(t, got)
				return
			}
			assert.IsType(t, tt.want, got)
		})
	}
}

func TestResolver_extract_storesEveryEntryInMemoryWhenUnbounded(t *testing.T) {
	for name, data := range map[string][]byte{
		"test.zip":    zipBytes(t, sampleFiles),
		"test.tar.gz": tarGzBytes(t, sampleFiles),
	} {
		t.Run(name, func(t *testing.T) {
			r, root := extractBytes(t, data, name, nil)
			assert.NoError(t, r.Truncated)
			assert.Zero(t, r.written)
			assert.Empty(t, filesIn(t, root))

			entries := readStore(t, r)
			assert.Equal(t, "content1", entries["file1.txt"].body)
			assert.Equal(t, "content2", entries["dir/file2.txt"].body)
		})
	}
}

func TestResolver_extract_diskLimitTruncatesAtTheEntryThatDoesNotFit(t *testing.T) {
	// each entry costs its index estimate plus its content on disk
	record := approxIndexBytes(tar.Header{Name: "file1.txt"})
	data := zipBytes(t, map[string]string{"file1.txt": "a", "file2.txt": "b", "file3.txt": "c"})

	r, _ := extractBytes(t, data, "test.zip", diskCharge(2*(record+1)+record))

	assert.Error(t, r.Truncated)
	assert.Equal(t, []string{"file1.txt", "file2.txt"}, storedNames(t, r), "the refused entry is not stored")
	entries := readStore(t, r)
	assert.Equal(t, "a", entries["file1.txt"].body)
	assert.Equal(t, "b", entries["file2.txt"].body)
}

func TestResolver_extract_diskLimitBitesMidEntry(t *testing.T) {
	// a tar is walked entry by entry, so the limit can bite part way through an entry
	data := tarGzBytes(t, map[string]string{
		"a/first.txt":  strings.Repeat("a", 40*1024),
		"b/second.txt": strings.Repeat("b", 40*1024),
	})
	const budget = 80 * 1024
	charge := diskCharge(budget)

	r, root := extractBytes(t, data, "test.tar.gz", charge)

	assert.Error(t, r.Truncated)
	assert.Equal(t, []string{"a", "a/first.txt", "b"}, storedNames(t, r), "the directory a refused entry implied stays")
	assert.Greater(t, r.written, int64(40*1024), "the first entry landed whole and the second part way")
	_, disk := charge.held()
	assert.LessOrEqual(t, disk, int64(budget))
	assert.Greater(t, disk, r.written, "the index estimate is charged to disk too")

	info, err := os.Stat(filepath.Join(root, spillFile(t, root)))
	require.NoError(t, err)
	assert.Equal(t, r.written, info.Size())
}

func TestResolver_extract_directoryOnlyArchivesAreBoundedByTheIndexEstimate(t *testing.T) {
	var entries []testEntry
	for i := range 50 {
		entries = append(entries, testEntry{name: fmt.Sprintf("d%04d/", i), dir: true})
	}
	room := approxIndexBytes(tar.Header{Name: "d0000"}) * 10

	for name, data := range map[string][]byte{
		"dirs.zip":    zipFromEntries(t, entries),
		"dirs.tar.gz": tarGzFromEntries(t, entries),
	} {
		t.Run(name, func(t *testing.T) {
			r, _ := extractBytes(t, data, name, diskCharge(room))
			assert.Error(t, r.Truncated)
			assert.Len(t, storedNames(t, r), 10)
		})
	}
}

func TestResolver_extract_entryNamesAreCleanedAndNothingIsWrittenUnderThem(t *testing.T) {
	entries := []testEntry{
		{name: "../../etc/passwd", body: "evil"},
		{name: "/etc/hosts", body: "pwned"},
		{name: "META-INF/", dir: true, mode: 0o555},
		{name: "META-INF/MANIFEST.MF", body: "Manifest-Version: 1.0"},
		{name: "passwd", link: "../../../../etc/passwd"},
		{name: "shadow", link: "/etc/shadow"},
		{name: "bin/link.txt", link: "../lib/real.txt"},
	}

	for name, data := range map[string][]byte{
		"evil.zip":    zipFromEntries(t, entries),
		"evil.tar.gz": tarGzFromEntries(t, entries),
	} {
		t.Run(name, func(t *testing.T) {
			r, root := extractBytes(t, data, name, nil)
			require.NoError(t, r.Truncated)

			assert.Equal(t, []string{"META-INF", "META-INF/MANIFEST.MF", "bin", "bin/link.txt", "etc", "etc/hosts", "etc/passwd", "passwd", "shadow"},
				storedNames(t, r))
			assert.Empty(t, filesIn(t, root), "entries live in the store, never under their own names")
			assert.NoFileExists(t, filepath.Join(t.TempDir(), "..", "etc", "passwd"))

			got := readStore(t, r)
			assert.Equal(t, "evil", got["etc/passwd"].body)
			assert.Equal(t, "pwned", got["etc/hosts"].body)
			assert.Equal(t, stereoscopeFile.TypeDirectory, got["META-INF"].kind)
			assert.Equal(t, fs.FileMode(0o555), got["META-INF"].mode.Perm())
			assert.Equal(t, "Manifest-Version: 1.0", got["META-INF/MANIFEST.MF"].body)

			// links are headers carrying their target verbatim; the index resolves them inside the archive
			for _, link := range []string{"passwd", "shadow", "bin/link.txt"} {
				assert.Equal(t, stereoscopeFile.TypeSymLink, got[link].kind)
				assert.Empty(t, got[link].body)
			}
			assert.Equal(t, "../../../../etc/passwd", got["passwd"].linkTarget)
			assert.Equal(t, "/etc/shadow", got["shadow"].linkTarget)
			assert.Equal(t, "../lib/real.txt", got["bin/link.txt"].linkTarget)
		})
	}
}

func TestResolver_extract_dataEdgeCases(t *testing.T) {
	t.Run("an empty archive is not an error", func(t *testing.T) {
		r, _ := extractBytes(t, zipBytes(t, map[string]string{}), "test.zip", nil)
		assert.Zero(t, r.entries)
		assert.NoError(t, r.Truncated)
	})

	t.Run("a zero-byte entry costs no disk", func(t *testing.T) {
		r, _ := extractBytes(t, zipBytes(t, map[string]string{"empty.txt": ""}), "test.zip", memCharge(0))
		assert.Equal(t, []string{"empty.txt"}, storedNames(t, r))
		assert.Zero(t, r.written)
		assert.Empty(t, readStore(t, r)["empty.txt"].body)
	})

	t.Run("unicode entry names survive", func(t *testing.T) {
		names := map[string]string{
			"café/naïve.txt": "accents",
			"日本語/ファイル.txt":   "japanese",
			"emoji-🎉.txt":    "emoji",
		}
		r, _ := extractBytes(t, zipBytes(t, names), "test.zip", nil)
		entries := readStore(t, r)
		for name, want := range names {
			assert.Equal(t, want, entries[name].body, name)
		}
	})

	t.Run("an entry name with too many path components is skipped and reported", func(t *testing.T) {
		atCap := strings.Repeat("a/", maxEntryNameDepth-1) + "f"
		data := zipBytes(t, map[string]string{
			atCap: "at the cap",
			strings.Repeat("b/", maxEntryNameDepth) + "f": "over the cap",
		})
		r, _ := extractBytes(t, data, "test.zip", nil)
		names := storedNames(t, r)
		assert.Contains(t, names, atCap)
		assert.Len(t, names, maxEntryNameDepth, "only the entry at the cap and its implied directories")
		assert.ErrorContains(t, r.Truncated, "path components")
	})

	t.Run("an entry whose chain is longer than a path is skipped and reported", func(t *testing.T) {
		// the chain is the archive's own path, the separator, then the name
		fits := strings.Repeat("a", MaxPathBytes-len("test-archive!/"))
		data := zipBytes(t, map[string]string{
			fits:       "at the cap",
			fits + "b": "over the cap",
		})
		r, _ := extractBytes(t, data, "test.zip", nil)
		assert.Equal(t, []string{fits}, storedNames(t, r))
		assert.ErrorContains(t, r.Truncated, "archive chain")
	})

	t.Run("an over-long entry name is skipped", func(t *testing.T) {
		data := zipBytes(t, map[string]string{
			strings.Repeat("a/", maxEntryNameBytes) + "f": "deep",
			"ok.txt": "fine",
		})
		r, _ := extractBytes(t, data, "test.zip", nil)
		assert.Equal(t, []string{"ok.txt"}, storedNames(t, r))
	})
}

func TestResolver_extract_unsafeEntryNamesAreRefusedAndReported(t *testing.T) {
	jar := string(zipBytes(t, map[string]string{"META-INF/MANIFEST.MF": "real"}))
	tests := []struct {
		name   string
		forged string
	}{
		{name: "archive path separator", forged: "a.jar!/META-INF/MANIFEST.MF"},
		{name: "line break", forged: "x\nlayerID: sha256:forged"},
		{name: "unicode line separator", forged: "x\u2028y"},
		{name: "C1 control", forged: "x\u0085y"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			data := zipBytes(t, map[string]string{"a.jar": jar, tt.forged: "forged"})
			r, _ := extractBytes(t, data, "outer.zip", nil)
			assert.Equal(t, []string{"a.jar"}, storedNames(t, r))
			require.Error(t, r.Truncated)
			assert.Contains(t, r.Truncated.Error(), fmt.Sprintf("%q", tt.forged))
		})
	}
}

func TestResolver_extract_excludedEntriesAreNeverStored(t *testing.T) {
	data := zipBytes(t, map[string]string{
		"keep.txt":          "kept",
		"vendor/lib.go":     "excluded by directory",
		"deep/down/pkg.rpm": "excluded by name",
	})
	limiter := NewLimiter(Limits{MaxMemoryBytes: 1 << 20, MaxDiskBytes: -1})
	r, _ := resolverIn(t, limiter.charge())
	content := bytes.NewReader(data)

	format, err := identifyFormat(context.Background(), "test.zip", content)
	require.NoError(t, err)
	err = r.extract(context.Background(), format, content,
		NewExclusions([]string{"**/vendor", "**/*.rpm"}))
	require.NoError(t, err)
	require.NoError(t, r.Truncated)

	assert.Equal(t, []string{"keep.txt"}, storedNames(t, r))
	mem, _ := limiter.InUse()
	assert.Equal(t, approxIndexBytes(tar.Header{Name: "keep.txt"})+4, mem, "an excluded entry costs nothing")
}

// a compressed tar reader decompresses a skipped entry to reach the next header, so skipping must still
// spend the budget or an excluded or oversized entry would decompress without bound
func TestResolver_extract_skippedCompressedTarBytesSpendTheBudget(t *testing.T) {
	big := strings.Repeat("\x00", 4<<20)
	tests := []struct {
		name       string
		exclusions []string
		entryCap   int64
	}{
		{name: "excluded entry", exclusions: []string{"**/*.bin"}, entryCap: maxEntryBytes},
		{name: "entry over the size cap", entryCap: 1 << 10},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			defer func(prev int64) { maxEntryBytes = prev }(maxEntryBytes)
			maxEntryBytes = tt.entryCap

			data := tarGzFromEntries(t, []testEntry{{name: "bomb.bin", body: big}, {name: "after.txt", body: "after"}})
			r, _ := resolverIn(t, memCharge(1<<30))
			r.budget = NewBudget(1 << 20)
			content := bytes.NewReader(data)
			format, err := identifyFormat(context.Background(), "test.tar.gz", content)
			require.NoError(t, err)

			require.NoError(t, r.extract(context.Background(), format, content, NewExclusions(tt.exclusions)))
			require.Error(t, r.Truncated)
			assert.Empty(t, storedNames(t, r), "the walk stopped at the entry that spent the budget")
			assert.Zero(t, r.budget.remaining)
		})
	}
}

// a body behind a header that doesn't read as a regular file (here a socket per its mode bits) is never
// opened, but the tar reader still decompresses it to reach the next header
func TestResolver_extract_bodiesOfNonRegularTarEntriesSpendTheBudget(t *testing.T) {
	var buf bytes.Buffer
	gw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gw)
	body := strings.Repeat("\x00", 4<<20)
	require.NoError(t, tw.WriteHeader(&tar.Header{Name: "sock", Typeflag: tar.TypeReg, Mode: 0o140644, Size: int64(len(body))}))
	_, err := tw.Write([]byte(body))
	require.NoError(t, err)
	require.NoError(t, tw.WriteHeader(&tar.Header{Name: "after.txt", Typeflag: tar.TypeReg, Mode: 0o644, Size: 5}))
	_, err = tw.Write([]byte("after"))
	require.NoError(t, err)
	require.NoError(t, tw.Close())
	require.NoError(t, gw.Close())

	r, _ := resolverIn(t, memCharge(1<<30))
	r.budget = NewBudget(1 << 20)
	content := bytes.NewReader(buf.Bytes())
	format, err := identifyFormat(context.Background(), "test.tar.gz", content)
	require.NoError(t, err)

	require.NoError(t, r.extract(context.Background(), format, content, nil))
	assert.ErrorIs(t, r.Truncated, ErrBudgetSpent)
	assert.Empty(t, storedNames(t, r))
	assert.Zero(t, r.budget.remaining)
}

// a zip or a plain tar seeks past what it skips, so an excluded entry there costs nothing
func TestResolver_extract_skippedSeekableBytesAreFree(t *testing.T) {
	entries := []testEntry{{name: "bomb.bin", body: strings.Repeat("\x00", 4<<20)}, {name: "after.txt", body: "after"}}
	var plainTar bytes.Buffer
	tw := tar.NewWriter(&plainTar)
	for _, e := range entries {
		hdr := e.header()
		require.NoError(t, tw.WriteHeader(&hdr))
		_, err := tw.Write([]byte(e.body))
		require.NoError(t, err)
	}
	require.NoError(t, tw.Close())

	for name, data := range map[string][]byte{"test.zip": zipFromEntries(t, entries), "test.tar": plainTar.Bytes()} {
		t.Run(name, func(t *testing.T) {
			r, _ := resolverIn(t, memCharge(1<<30))
			r.budget = NewBudget(1 << 20)
			content := bytes.NewReader(data)
			format, err := identifyFormat(context.Background(), name, content)
			require.NoError(t, err)

			require.NoError(t, r.extract(context.Background(), format, content, NewExclusions([]string{"**/*.bin"})))
			require.NoError(t, r.Truncated)
			assert.Equal(t, []string{"after.txt"}, storedNames(t, r))
		})
	}
}

func TestExtract_readsEntriesAndDigestsTheArchive(t *testing.T) {
	data := zipBytes(t, map[string]string{"dir/hello.txt": "hello world"})

	extracted, err := Extract(context.Background(), bytes.NewReader(data), file.Coordinates{RealPath: "app.war", FileSystemID: "parentFS", FullPath: "app.war!/some/path/app.zip"}, nil, nil)
	require.NoError(t, err)
	require.NotNil(t, extracted)
	t.Cleanup(extracted.Cleanup)

	assert.NoError(t, extracted.Truncated)
	require.Len(t, extracted.Digests, 1)
	assert.Equal(t, "sha1", extracted.Digests[0].Algorithm)

	locations, err := extracted.FilesByGlob("**/*.txt")
	require.NoError(t, err)
	require.Len(t, locations, 1)
	assert.Equal(t, file.Coordinates{RealPath: "app.war", FileSystemID: "parentFS", FullPath: "app.war!/some/path/app.zip!/dir/hello.txt"},
		locations[0].Coordinates)

	reader, err := extracted.FileContentsByLocation(locations[0])
	require.NoError(t, err)
	body, err := io.ReadAll(reader)
	require.NoError(t, err)
	assert.Equal(t, "hello world", string(body))
}

func TestExtract_heldContentIsReleasedOnceExtracted(t *testing.T) {
	// the archive's own bytes are only needed to extract and digest it; afterwards the limiter holds
	// the entries and the index estimate alone
	data := zipBytes(t, map[string]string{"hello.txt": "hi"})
	limiter := NewLimiter(Limits{MaxMemoryBytes: -1, MaxDiskBytes: -1})

	extracted, err := Extract(context.Background(), unseekable{bytes.NewReader(data)}, file.NewCoordinates("app.zip", ""), limiter, nil)
	require.NoError(t, err)
	t.Cleanup(extracted.Cleanup)

	mem, disk := limiter.InUse()
	assert.Equal(t, approxIndexBytes(tar.Header{Name: "hello.txt"})+2, mem)
	assert.Zero(t, disk)
}

func TestExtract_heldContentWrittenToDiskStaysUntilCleanup(t *testing.T) {
	// only a top-level stream is ever held; a nested archive is read out of its parent, which is held
	// for the whole descent anyway, so spilled bytes wait for Cleanup with the entries
	ctx, root := scanContext(t)
	data := zipBytes(t, map[string]string{"hello.txt": "hi"})
	limiter := NewLimiter(Limits{MaxMemoryBytes: 0, MaxDiskBytes: -1})

	extracted, err := Extract(ctx, unseekable{bytes.NewReader(data)}, file.NewCoordinates("app.zip", ""), limiter, nil)
	require.NoError(t, err)
	t.Cleanup(extracted.Cleanup)

	require.Len(t, filesIn(t, root), 1, "the archive's bytes and its entries share one file")
	_, disk := limiter.InUse()
	assert.Equal(t, approxIndexBytes(tar.Header{Name: "hello.txt"})+2+int64(len(data)), disk)

	extracted.Cleanup()
	assert.Empty(t, filesIn(t, root))
	_, disk = limiter.InUse()
	assert.Zero(t, disk)
}

func TestExtract_aTruncatedStreamKeepsWhatWasRead(t *testing.T) {
	// a .tar.gz cut off partway breaks the stream for every entry after the cut; the ones before it are
	// still good and must not be thrown away
	noise := make([]byte, 64*1024)
	rand.New(rand.NewSource(1)).Read(noise)
	data := tarGzBytes(t, map[string]string{"a.txt": "first", "b.bin": string(noise)})
	cut := data[:len(data)/2]

	extracted, err := Extract(context.Background(), bytes.NewReader(cut), file.NewCoordinates("app.tar.gz", ""), NewLimiter(unboundedLimits), nil)
	require.NoError(t, err)
	require.NotNil(t, extracted)
	t.Cleanup(extracted.Cleanup)

	assert.Error(t, extracted.Truncated)
	locations, err := extracted.FilesByGlob("**")
	require.NoError(t, err)
	assert.Equal(t, []string{"/a.txt"}, localPaths(locations))
}

func TestExtract_aPanicStillReleasesEverything(t *testing.T) {
	// a decoder panicking on hostile bytes must not leak the charge or the spill file
	ctx, root := scanContext(t)
	limiter := NewLimiter(Limits{MaxMemoryBytes: 0, MaxDiskBytes: -1})

	require.Panics(t, func() {
		_, _ = Extract(ctx, &panicsAfter{n: 4096}, file.NewCoordinates("app.zip", ""), limiter, nil)
	})

	mem, disk := limiter.InUse()
	assert.Zero(t, mem)
	assert.Zero(t, disk)
	assert.Empty(t, filesIn(t, root))
}

// panicsAfter hands out n zero bytes, then panics.
type panicsAfter struct{ n int }

func (p *panicsAfter) Read(b []byte) (int, error) {
	if p.n <= 0 {
		panic("decoder blew up")
	}
	n := min(len(b), p.n)
	clear(b[:n])
	p.n -= n
	return n, nil
}

func TestExtract_archiveBytesThatCannotBePlacedAreSkipped(t *testing.T) {
	data := zipBytes(t, sampleFiles)
	limiter := NewLimiter(Limits{MaxMemoryBytes: 0, MaxDiskBytes: 0})

	_, err := Extract(context.Background(), unseekable{bytes.NewReader(data)}, file.NewCoordinates("app.zip", ""), limiter, nil)
	assert.ErrorIs(t, err, ErrDiskLimitReached)

	// read in place, the same bytes cost nothing; only the entries are refused
	extracted, err := Extract(context.Background(), bytes.NewReader(data), file.NewCoordinates("app.zip", ""), limiter, nil)
	require.NoError(t, err)
	require.NotNil(t, extracted)
	t.Cleanup(extracted.Cleanup)
	assert.Error(t, extracted.Truncated)
	locations, err := extracted.FilesByGlob("**/*")
	require.NoError(t, err)
	assert.Empty(t, locations)
}

func Test_HasZipEndOfCentralDirectory(t *testing.T) {
	largeELFStub := append([]byte("\x7fELF"), make([]byte, 128*1024)...)
	strayEOCD := append(append([]byte("\x7fELF"), make([]byte, 1024)...), 'P', 'K', 0x05, 0x06)
	strayEOCD = append(strayEOCD, bytes.Repeat([]byte{0x41}, 64)...)

	strayZeroEOCD := append([]byte{'P', 'K', 0x05, 0x06}, make([]byte, 25)...)
	// Earlier stray zeroed EOCD followed by another bogus EOCD starting at len-22 (invalid fields).
	earlierZeroThenBogus := append(slices.Clone(strayZeroEOCD), 'P', 'K', 0x05, 0x06)
	earlierZeroThenBogus = append(earlierZeroThenBogus, bytes.Repeat([]byte{0x7f}, zipEOCDMinLen-4)...)

	// Stub-prefixed zip with an insecure entry path (exercises traversal path compatibility).
	insecureStubZip := append(slices.Clone(largeELFStub), zipFromEntries(t, []testEntry{{name: "../escape.txt", body: "hi"}})...)

	// Minimal valid ZIP64 archive (1 entry with ZIP64 EOCD + locator + sentinel EOCD).
	plainZip := zipBytes(t, map[string]string{"a.txt": "hello"})
	plainEOCDPos := bytes.LastIndex(plainZip, zipEOCDSignature)
	require.Greater(t, plainEOCDPos, 0)
	plainDirSize := uint64(binary.LittleEndian.Uint32(plainZip[plainEOCDPos+12 : plainEOCDPos+16]))
	plainDirOff := uint64(binary.LittleEndian.Uint32(plainZip[plainEOCDPos+16 : plainEOCDPos+20]))
	validZip64 := slices.Clone(plainZip[:plainEOCDPos])
	z64Off := uint64(len(validZip64))
	z64Rec := make([]byte, zip64EOCDMinLen)
	copy(z64Rec[:4], zip64EOCDSignature)
	binary.LittleEndian.PutUint64(z64Rec[4:12], 44)
	binary.LittleEndian.PutUint64(z64Rec[24:32], 1)
	binary.LittleEndian.PutUint64(z64Rec[32:40], 1)
	binary.LittleEndian.PutUint64(z64Rec[40:48], plainDirSize)
	binary.LittleEndian.PutUint64(z64Rec[48:56], plainDirOff)
	validZip64 = append(validZip64, z64Rec...)
	z64Loc := make([]byte, zip64EOCDLocatorLen)
	copy(z64Loc[:4], zip64EOCDLocatorSignature)
	binary.LittleEndian.PutUint64(z64Loc[8:16], z64Off)
	binary.LittleEndian.PutUint32(z64Loc[16:20], 1)
	validZip64 = append(validZip64, z64Loc...)
	z64EOCD := make([]byte, zipEOCDMinLen)
	copy(z64EOCD[:4], zipEOCDSignature)
	binary.LittleEndian.PutUint16(z64EOCD[10:12], 0xffff)
	binary.LittleEndian.PutUint32(z64EOCD[12:16], 0xffffffff)
	binary.LittleEndian.PutUint32(z64EOCD[16:20], 0xffffffff)
	validZip64 = append(validZip64, z64EOCD...)

	var commentedZip bytes.Buffer
	zw := zip.NewWriter(&commentedZip)
	w, err := zw.Create("a.txt")
	require.NoError(t, err)
	_, err = w.Write([]byte("hello"))
	require.NoError(t, err)
	require.NoError(t, zw.SetComment("archive comment with extra text"))
	require.NoError(t, zw.Close())

	// Valid zip whose archive comment contains "PK\x05\x06" followed by 18+ bytes whose decoded
	// comment length exceeds the remaining tail bytes.
	var sigInCommentZip bytes.Buffer
	zwSig := zip.NewWriter(&sigInCommentZip)
	ws, err := zwSig.Create("a.txt")
	require.NoError(t, err)
	_, err = ws.Write([]byte("hello"))
	require.NoError(t, err)
	sigComment := append([]byte{'P', 'K', 0x05, 0x06}, bytes.Repeat([]byte{0xff}, 20)...)
	require.NoError(t, zwSig.SetComment(string(sigComment)))
	require.NoError(t, zwSig.Close())

	// Valid non-ZIP64 archive whose 16-bit record count wrapped to 0 while dirSize > 0.
	wrappedCountZip := slices.Clone(plainZip)
	binary.LittleEndian.PutUint16(wrappedCountZip[plainEOCDPos+10:plainEOCDPos+12], 0)

	// Empty EOCD with out-of-bounds dirOff (> eocdPos) must be rejected.
	oobDirOffEmptyEOCD := make([]byte, zipEOCDMinLen)
	copy(oobDirOffEmptyEOCD[:4], zipEOCDSignature)
	binary.LittleEndian.PutUint32(oobDirOffEmptyEOCD[16:20], 0xfffffffe)

	// Crafted ZIP64 with z64Pos < z64Off and records=0, dirSize=0 must be rejected.
	oobZip64 := make([]byte, 0, zip64EOCDMinLen+zip64EOCDLocatorLen+zipEOCDMinLen)
	z64OOB := make([]byte, zip64EOCDMinLen)
	copy(z64OOB[:4], zip64EOCDSignature)
	binary.LittleEndian.PutUint64(z64OOB[4:12], 44)
	binary.LittleEndian.PutUint64(z64OOB[48:56], 64) // z64Off > z64Pos (0)
	oobZip64 = append(oobZip64, z64OOB...)
	z64OOBLoc := make([]byte, zip64EOCDLocatorLen)
	copy(z64OOBLoc[:4], zip64EOCDLocatorSignature)
	binary.LittleEndian.PutUint64(z64OOBLoc[8:16], 0)
	binary.LittleEndian.PutUint32(z64OOBLoc[16:20], 1)
	oobZip64 = append(oobZip64, z64OOBLoc...)
	oobZip64 = append(oobZip64, z64EOCD...)

	tests := []struct {
		name string
		data []byte
		want bool
	}{
		{"a plain zip", zipBytes(t, sampleFiles), true},
		{"an empty zip", zipBytes(t, map[string]string{}), true},
		{"a zip with a comment", commentedZip.Bytes(), true},
		{"a zip whose comment contains PK\\x05\\x06 with invalid length", sigInCommentZip.Bytes(), true},
		{"a zip with wrapped 16-bit record count 0 and non-zero dirSize", wrappedCountZip, true},
		{"a zip behind a launcher script", append([]byte("#!/bin/bash\nexit 0\n"), zipBytes(t, sampleFiles)...), true},
		{"a zip behind a large ELF stub", append(slices.Clone(largeELFStub), zipBytes(t, sampleFiles)...), true},
		{"a stub-prefixed zip with an insecure entry path", insecureStubZip, true},
		{"a valid ZIP64 archive", validZip64, true},
		{"a binary with stray EOCD bytes", strayEOCD, false},
		{"stray zeroed EOCD not ending at EOF", strayZeroEOCD, false},
		{"earlier stray zeroed EOCD followed by invalid trailing EOCD", earlierZeroThenBogus, false},
		{"empty EOCD with out-of-bounds dirOff", oobDirOffEmptyEOCD, false},
		{"ZIP64 empty EOCD with dirOff past z64Pos", oobZip64, false},
		{"prose", []byte("this is not an archive, it is a sentence"), false},
		{"a tar.gz", tarGzBytes(t, sampleFiles), false},
		{"empty", nil, false},
		{"shorter than the signature", []byte("PK"), false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, HasZipEndOfCentralDirectory(bytes.NewReader(tt.data)))
		})
	}

	t.Run("non-zip binary rejects in a single tail ReadAt", func(t *testing.T) {
		cr := &countingReaderAtSeeker{Reader: bytes.NewReader(largeELFStub)}
		assert.False(t, HasZipEndOfCentralDirectory(cr))
		assert.Equal(t, 1, cr.readAtCalls)
	})

	t.Run("crafted 98-byte ZIP64 OOM trailer on a 10 GiB file rejects in O(1) memory and reads", func(t *testing.T) {
		const virtualSize int64 = 10 << 30
		trailer := make([]byte, 0, zip64EOCDMinLen+zip64EOCDLocatorLen+zipEOCDMinLen)
		z64 := make([]byte, zip64EOCDMinLen)
		copy(z64[:4], zip64EOCDSignature)
		binary.LittleEndian.PutUint64(z64[4:12], 44)
		binary.LittleEndian.PutUint64(z64[32:40], uint64(virtualSize)/30)
		binary.LittleEndian.PutUint64(z64[40:48], 0) // directorySize = 0
		binary.LittleEndian.PutUint64(z64[48:56], 0) // directoryOffset = 0
		trailer = append(trailer, z64...)

		loc := make([]byte, zip64EOCDLocatorLen)
		copy(loc[:4], zip64EOCDLocatorSignature)
		binary.LittleEndian.PutUint64(loc[8:16], uint64(virtualSize-int64(len(z64)+zip64EOCDLocatorLen+zipEOCDMinLen)))
		binary.LittleEndian.PutUint32(loc[16:20], 1)
		trailer = append(trailer, loc...)

		eocd := make([]byte, zipEOCDMinLen)
		copy(eocd[:4], zipEOCDSignature)
		binary.LittleEndian.PutUint16(eocd[10:12], 0xffff)
		binary.LittleEndian.PutUint32(eocd[12:16], 0xffffffff)
		binary.LittleEndian.PutUint32(eocd[16:20], 0xffffffff)
		trailer = append(trailer, eocd...)

		vr := &virtualTailReader{size: virtualSize, tail: trailer}
		assert.False(t, HasZipEndOfCentralDirectory(vr))
		assert.Equal(t, 1, vr.readAtCalls)
	})

	t.Run("repeated EOCD pattern does not amplify ReadAt syscalls", func(t *testing.T) {
		pattern := []byte{'P', 'K', 0x05, 0x06, 0x2e, 0x00, 0x00, 0x00}
		crafted := bytes.Repeat(pattern, (maxZipEOCDSearch/len(pattern))+1)[:maxZipEOCDSearch]
		cr := &countingReaderAtSeeker{Reader: bytes.NewReader(crafted)}
		assert.False(t, HasZipEndOfCentralDirectory(cr))
		assert.LessOrEqual(t, cr.readAtCalls, 4)
	})

	t.Run("short ReadAt returning EOF is rejected", func(t *testing.T) {
		data := zipBytes(t, sampleFiles)
		sr := &shortReadAtSeeker{Reader: bytes.NewReader(data)}
		assert.False(t, HasZipEndOfCentralDirectory(sr))
	})
}

type countingReaderAtSeeker struct {
	*bytes.Reader
	readAtCalls int
}

func (c *countingReaderAtSeeker) ReadAt(p []byte, off int64) (int, error) {
	c.readAtCalls++
	return c.Reader.ReadAt(p, off)
}

type shortReadAtSeeker struct {
	*bytes.Reader
}

func (s *shortReadAtSeeker) ReadAt(p []byte, off int64) (int, error) {
	if len(p) == 0 {
		return 0, io.EOF
	}
	n, _ := s.Reader.ReadAt(p[:len(p)-1], off)
	return n, io.EOF
}

// virtualTailReader simulates a multi-gigabyte file whose bytes are zeros except for optional head,
// mid-file patch, and tail slices.
type virtualTailReader struct {
	size        int64
	head        []byte
	patchAt     int64
	patch       []byte
	tail        []byte
	pos         int64
	readAtCalls int
}

func (v *virtualTailReader) Read(p []byte) (int, error) {
	n, err := v.ReadAt(p, v.pos)
	v.pos += int64(n)
	return n, err
}

func copyOverlay(dst []byte, readOff int64, overlayOff int64, overlay []byte) {
	if len(overlay) == 0 {
		return
	}
	readEnd := readOff + int64(len(dst))
	overlayEnd := overlayOff + int64(len(overlay))
	start := max(readOff, overlayOff)
	end := min(readEnd, overlayEnd)
	if start < end {
		copy(dst[start-readOff:end-readOff], overlay[start-overlayOff:end-overlayOff])
	}
}

func (v *virtualTailReader) ReadAt(p []byte, off int64) (int, error) {
	v.readAtCalls++
	if off < 0 || off >= v.size {
		return 0, io.EOF
	}
	avail := min(int64(len(p)), v.size-off)
	dst := p[:avail]
	clear(dst)
	copyOverlay(dst, off, 0, v.head)
	copyOverlay(dst, off, v.patchAt, v.patch)
	copyOverlay(dst, off, v.size-int64(len(v.tail)), v.tail)
	if avail < int64(len(p)) {
		return int(avail), io.EOF
	}
	return int(avail), nil
}

func (v *virtualTailReader) Seek(offset int64, whence int) (int64, error) {
	switch whence {
	case io.SeekStart:
		v.pos = offset
	case io.SeekCurrent:
		v.pos += offset
	case io.SeekEnd:
		v.pos = v.size + offset
	}
	return v.pos, nil
}

type panickingReaderAtSeeker struct{}

func (panickingReaderAtSeeker) Read([]byte) (int, error)          { panic("boom") }
func (panickingReaderAtSeeker) ReadAt([]byte, int64) (int, error) { panic("boom") }
func (panickingReaderAtSeeker) Seek(int64, int) (int64, error)    { return 0, nil }

type panickingSeekReader struct {
	*bytes.Reader
}

func (panickingSeekReader) Seek(int64, int) (int64, error) { panic("seek boom") }

func Test_MayHideAnAppendedArchive(t *testing.T) {
	launcher := append([]byte("#!/bin/bash\nexit 0\n"), zipBytes(t, sampleFiles)...)
	largeSFX := append(append([]byte("\x7fELF"), make([]byte, 128*1024)...), zipBytes(t, sampleFiles)...)
	strayEOCD := append(append([]byte("\x7fELF"), make([]byte, 1024)...), 'P', 'K', 0x05, 0x06)
	strayEOCD = append(strayEOCD, bytes.Repeat([]byte{0x41}, 64)...)
	prose := []byte("plain text, whatever the extension claims")

	t.Run("a seekable reader is rewound and returned as is", func(t *testing.T) {
		reader := bytes.NewReader(launcher)
		got, found := MayHideAnAppendedArchive(reader)
		assert.True(t, found)
		assert.Same(t, reader, got)
		rest, err := io.ReadAll(got)
		require.NoError(t, err)
		assert.Equal(t, launcher, rest)
	})

	t.Run("a seekable reader with a stub larger than 64 KiB is detected via EOCD", func(t *testing.T) {
		reader := bytes.NewReader(largeSFX)
		got, found := MayHideAnAppendedArchive(reader)
		assert.True(t, found)
		assert.Same(t, reader, got)
		rest, err := io.ReadAll(got)
		require.NoError(t, err)
		assert.Equal(t, largeSFX, rest)
	})

	t.Run("a seekable binary with stray EOCD bytes hides nothing", func(t *testing.T) {
		reader := bytes.NewReader(strayEOCD)
		got, found := MayHideAnAppendedArchive(reader)
		assert.False(t, found)
		assert.Same(t, reader, got)
		rest, err := io.ReadAll(got)
		require.NoError(t, err)
		assert.Equal(t, strayEOCD, rest)
	})

	t.Run("an unseekable reader replays what was consumed", func(t *testing.T) {
		got, found := MayHideAnAppendedArchive(unseekable{bytes.NewReader(launcher)})
		assert.True(t, found)
		rest, err := io.ReadAll(got)
		require.NoError(t, err)
		assert.Equal(t, launcher, rest)
	})

	t.Run("prose hides nothing", func(t *testing.T) {
		got, found := MayHideAnAppendedArchive(unseekable{bytes.NewReader(prose)})
		assert.False(t, found)
		rest, err := io.ReadAll(got)
		require.NoError(t, err)
		assert.Equal(t, prose, rest)
	})
}

func TestExtract_selfExtractingZipBehindLargeELFStub(t *testing.T) {
	sfx := append(append([]byte("\x7fELF"), make([]byte, 128*1024)...), zipBytes(t, sampleFiles)...)

	extracted, err := Extract(context.Background(), bytes.NewReader(sfx), file.NewCoordinates("bazel-9.3.1-linux-x86_64", ""), nil, nil)
	require.NoError(t, err)
	require.NotNil(t, extracted)
	t.Cleanup(extracted.Cleanup)

	assert.NoError(t, extracted.Truncated)
	locations, err := extracted.FilesByGlob("**/*")
	require.NoError(t, err)
	assert.Equal(t, []string{"/dir/file2.txt", "/file1.txt"}, localPaths(locations))
}

func TestExtract_unseekableStreamExceedingBudgetReturnsErrBudgetSpent(t *testing.T) {
	payload := zipBytes(t, sampleFiles)
	ctx := WithBudget(context.Background(), NewBudget(16))

	extracted, err := Extract(ctx, unseekable{bytes.NewReader(payload)}, file.NewCoordinates("tiny.zip", ""), nil, nil)
	assert.Nil(t, extracted)
	assert.ErrorIs(t, err, ErrBudgetSpent)
}

func Test_IsZipArchive(t *testing.T) {
	ctx := context.Background()
	emptyEOCD := append([]byte{'P', 'K', 0x05, 0x06}, make([]byte, 18)...)
	sfx := append(append([]byte("\x7fELF"), make([]byte, 128*1024)...), zipBytes(t, sampleFiles)...)
	tarGzWithTrailingEOCD := append(tarGzBytes(t, sampleFiles), emptyEOCD...)

	// A plain tar whose last entry is a .jar still ends with tar's 1024-byte zero trailer,
	// leaving the jar's valid EOCD within the 65 KiB tail window.
	var tarEndingInJar bytes.Buffer
	tw := tar.NewWriter(&tarEndingInJar)
	jarData := zipBytes(t, sampleFiles)
	require.NoError(t, tw.WriteHeader(&tar.Header{Name: "app.jar", Mode: 0o644, Size: int64(len(jarData)), Typeflag: tar.TypeReg}))
	_, err := tw.Write(jarData)
	require.NoError(t, err)
	require.NoError(t, tw.Close())

	// USTAR tar whose first entry filename starts with "PK\x03\x04" and ends in a jar.
	var pkTarEndingInJar bytes.Buffer
	twPK := tar.NewWriter(&pkTarEndingInJar)
	require.NoError(t, twPK.WriteHeader(&tar.Header{Name: "PK\x03\x04app.jar", Mode: 0o644, Size: int64(len(jarData)), Typeflag: tar.TypeReg}))
	_, err = twPK.Write(jarData)
	require.NoError(t, err)
	require.NoError(t, twPK.Close())

	// 60-byte lzip (dictSize = 512 MiB) + trailing empty zip EOCD and tiny zstd + trailing empty EOCD.
	lzipPolyglot := append([]byte("LZIP\x01\x1d"), make([]byte, 16)...)
	eocd16 := make([]byte, zipEOCDMinLen)
	copy(eocd16[:4], zipEOCDSignature)
	binary.LittleEndian.PutUint16(eocd16[20:22], 16)
	lzipPolyglot = append(lzipPolyglot, eocd16...)
	comment16 := make([]byte, 16)
	binary.LittleEndian.PutUint64(comment16[:8], 512<<20)
	lzipPolyglot = append(lzipPolyglot, comment16...)
	zstdPolyglot := append([]byte{0x28, 0xb5, 0x2f, 0xfd, 0x00, 0xf8}, emptyEOCD...)

	tests := []struct {
		name     string
		filename string
		data     []byte
		want     bool
	}{
		{"plain extensionless zip", "bundle", zipBytes(t, sampleFiles), true},
		{"Java resource adapter zip named .rar", "adapter.rar", zipBytes(t, sampleFiles), true},
		{"valid zip whose name contains .gz", "app.gz.jar", zipBytes(t, sampleFiles), true},
		{"stub starting with ASCII HK (zlib header collision) + zip", "hk-sfx", append([]byte("HK-stub\n"), zipBytes(t, sampleFiles)...), true},
		{"self-extracting ELF with appended zip", "bazel-9.3.1-linux-x86_64", sfx, true},
		{"extensionless tar.gz with appended empty EOCD", "payload", tarGzWithTrailingEOCD, false},
		{"extensionless tar ending in a jar", "archive", tarEndingInJar.Bytes(), false},
		{"tar ending in jar disguised as .zip.jar", "disguised.zip.jar", tarEndingInJar.Bytes(), false},
		{"USTAR tar with PK\\x03\\x04 entry name ending in jar", "disguised.zip.jar", pkTarEndingInJar.Bytes(), false},
		{"6-byte lzip stream does not panic", "tiny", []byte("LZIP\x01\x0c"), false},
		{"60-byte lzip 512 MiB dict polyglot with empty EOCD", "poly", lzipPolyglot, false},
		{"tiny zstd frame with trailing empty EOCD", "poly", zstdPolyglot, false},
		{"4-byte PK\\x03\\x04 without EOCD", "not-a-zip", []byte{'P', 'K', 0x03, 0x04}, false},
		{"plain text", "readme", []byte("not an archive"), false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, IsZipArchive(ctx, tt.filename, bytes.NewReader(tt.data)))
		})
	}

	t.Run("recovers from panics by failing closed", func(t *testing.T) {
		assert.False(t, IsZipArchive(ctx, "nil", nil))
		assert.False(t, IsZipArchive(ctx, "panic", panickingReaderAtSeeker{}))
		assert.False(t, IsZipArchive(ctx, "panic-seek", panickingSeekReader{Reader: bytes.NewReader([]byte("hello"))}))
	})

	t.Run("non-zip binary short-circuits in two bounded reads", func(t *testing.T) {
		plain := append([]byte("\x7fELF"), make([]byte, 128*1024)...)
		cr := &countingReaderAtSeeker{Reader: bytes.NewReader(plain)}
		assert.False(t, IsZipArchive(ctx, "plain-bin", cr))
		assert.LessOrEqual(t, cr.readAtCalls, 2)
	})
}

func TestExtract_zip64CentralDirectoryOOMIsBlockedBeforeNewReader(t *testing.T) {
	ctx := context.Background()

	buildZip64Trailer := func(virtualSize int64, records, dirSize, dirOff uint64) []byte {
		trailer := make([]byte, 0, zip64EOCDMinLen+zip64EOCDLocatorLen+zipEOCDMinLen)
		z64 := make([]byte, zip64EOCDMinLen)
		copy(z64[:4], zip64EOCDSignature)
		binary.LittleEndian.PutUint64(z64[4:12], 44)
		binary.LittleEndian.PutUint64(z64[32:40], records)
		binary.LittleEndian.PutUint64(z64[40:48], dirSize)
		binary.LittleEndian.PutUint64(z64[48:56], dirOff)
		trailer = append(trailer, z64...)

		loc := make([]byte, zip64EOCDLocatorLen)
		copy(loc[:4], zip64EOCDLocatorSignature)
		binary.LittleEndian.PutUint64(loc[8:16], uint64(virtualSize-int64(zip64EOCDMinLen+zip64EOCDLocatorLen+zipEOCDMinLen)))
		binary.LittleEndian.PutUint32(loc[16:20], 1)
		trailer = append(trailer, loc...)

		eocd := make([]byte, zipEOCDMinLen)
		copy(eocd[:4], zipEOCDSignature)
		binary.LittleEndian.PutUint16(eocd[10:12], 0xffff)
		binary.LittleEndian.PutUint32(eocd[12:16], 0xffffffff)
		binary.LittleEndian.PutUint32(eocd[16:20], 0xffffffff)
		trailer = append(trailer, eocd...)
		return trailer
	}

	t.Run("PK\\x03\\x04 head with crafted 98-byte ZIP64 OOM trailer is rejected without invoking NewReader", func(t *testing.T) {
		const virtualSize int64 = 10 << 30
		vr := &virtualTailReader{
			size: virtualSize,
			head: []byte{'P', 'K', 0x03, 0x04},
			tail: buildZip64Trailer(virtualSize, uint64(virtualSize)/30, 0, 0),
		}
		assert.False(t, IsZipArchive(ctx, "evil", vr))
		extracted, err := Extract(ctx, vr, file.NewCoordinates("evil.zip", ""), NewLimiter(Limits{MaxMemoryBytes: 10 << 20, MaxDiskBytes: 100 << 20}), nil)
		assert.Nil(t, extracted)
		assert.ErrorIs(t, err, ErrInvalidZipFormat)
	})

	t.Run("single valid CD header with inflated ZIP64 dirSize/records truncates before NewReader", func(t *testing.T) {
		const virtualSize int64 = 10 << 30
		const dirSize uint64 = 6 << 30
		records := dirSize / zipCDHeaderMinLen
		z64Pos := virtualSize - int64(zip64EOCDMinLen+zip64EOCDLocatorLen+zipEOCDMinLen)
		cdPos := z64Pos - int64(dirSize)

		validCD := make([]byte, zipCDHeaderMinLen+4)
		copy(validCD[:4], zipCDHeaderSignature)
		binary.LittleEndian.PutUint16(validCD[28:30], 4)
		copy(validCD[zipCDHeaderMinLen:], "a.tx")

		vr := &virtualTailReader{
			size:    virtualSize,
			head:    []byte("\x7fELF"),
			patchAt: cdPos,
			patch:   validCD,
			tail:    buildZip64Trailer(virtualSize, records, dirSize, 0),
		}
		limiter := NewLimiter(Limits{MaxMemoryBytes: 10 << 20, MaxDiskBytes: 100 << 20})
		r := newResolver(ctx, file.NewCoordinates("evil-sfx", ""), limiter.charge())
		t.Cleanup(r.Cleanup)

		require.NoError(t, r.extract(ctx, archives.Zip{}, vr, nil))
		assert.ErrorContains(t, r.Truncated, "zip central directory exceeds memory limit")
		locs, err := r.FilesByGlob("**/*")
		require.NoError(t, err)
		assert.Empty(t, locs)
		peakMem, _ := limiter.Peak()
		assert.Zero(t, peakMem)
	})

	t.Run("records=0 dirSize=0 dirOff=0 baseOffset fallback is bounded before NewReader", func(t *testing.T) {
		const virtualSize int64 = 10 << 30
		validCD := make([]byte, zipCDHeaderMinLen+4)
		copy(validCD[:4], zipCDHeaderSignature)
		binary.LittleEndian.PutUint16(validCD[28:30], 4)
		copy(validCD[zipCDHeaderMinLen:], "a.tx")

		eocd := make([]byte, zipEOCDMinLen)
		copy(eocd[:4], zipEOCDSignature)
		vr := &virtualTailReader{size: virtualSize, head: validCD, tail: eocd}

		limiter := NewLimiter(Limits{MaxMemoryBytes: 10 << 20, MaxDiskBytes: 100 << 20})
		r := newResolver(ctx, file.NewCoordinates("bypass1.zip", ""), limiter.charge())
		t.Cleanup(r.Cleanup)
		require.NoError(t, r.extract(ctx, archives.Zip{}, vr, nil))
		assert.ErrorContains(t, r.Truncated, "zip central directory exceeds memory limit")
	})

	t.Run("records=1 dirSize=46 dirOff=0 baseOffset fallback is bounded before NewReader", func(t *testing.T) {
		const virtualSize int64 = 10 << 30
		validCD := make([]byte, zipCDHeaderMinLen)
		copy(validCD[:4], zipCDHeaderSignature)

		eocd := make([]byte, zipEOCDMinLen)
		copy(eocd[:4], zipEOCDSignature)
		binary.LittleEndian.PutUint16(eocd[10:12], 1)
		binary.LittleEndian.PutUint32(eocd[12:16], zipCDHeaderMinLen)
		vr := &virtualTailReader{size: virtualSize, head: validCD, tail: eocd}

		limiter := NewLimiter(Limits{MaxMemoryBytes: 10 << 20, MaxDiskBytes: 100 << 20})
		r := newResolver(ctx, file.NewCoordinates("bypass2.zip", ""), limiter.charge())
		t.Cleanup(r.Cleanup)
		require.NoError(t, r.extract(ctx, archives.Zip{}, vr, nil))
		assert.ErrorContains(t, r.Truncated, "zip central directory exceeds memory limit")
	})

	t.Run("early ZIP64 EOCD offset with large remaining span is bounded before NewReader", func(t *testing.T) {
		const virtualSize int64 = 10 << 30
		// Place CD at offset 8, ZIP64 EOCD at offset 100 (dirSize = 92, records = 2), and locator+EOCD at EOF.
		head := make([]byte, 156)
		copy(head[8:12], zipCDHeaderSignature) // Entry #1 (46 bytes at [8:54])
		copy(head[54:58], zipCDHeaderSignature)
		binary.LittleEndian.PutUint16(head[54+28:54+30], 102) // Entry #2 jumps past PK\x06\x06 at [100:156]
		copy(head[100:104], zip64EOCDSignature)
		binary.LittleEndian.PutUint64(head[100+4:100+12], 44)
		binary.LittleEndian.PutUint64(head[100+32:100+40], 2)
		binary.LittleEndian.PutUint64(head[100+40:100+48], 92)
		binary.LittleEndian.PutUint64(head[100+48:100+56], 8)

		tail := make([]byte, 0, zip64EOCDLocatorLen+zipEOCDMinLen)
		loc := make([]byte, zip64EOCDLocatorLen)
		copy(loc[:4], zip64EOCDLocatorSignature)
		binary.LittleEndian.PutUint64(loc[8:16], 100)
		binary.LittleEndian.PutUint32(loc[16:20], 1)
		tail = append(tail, loc...)
		eocd := make([]byte, zipEOCDMinLen)
		copy(eocd[:4], zipEOCDSignature)
		binary.LittleEndian.PutUint16(eocd[10:12], 0xffff)
		binary.LittleEndian.PutUint32(eocd[12:16], 0xffffffff)
		binary.LittleEndian.PutUint32(eocd[16:20], 0xffffffff)
		tail = append(tail, eocd...)

		vr := &virtualTailReader{size: virtualSize, head: head, tail: tail}
		limiter := NewLimiter(Limits{MaxMemoryBytes: 10 << 20, MaxDiskBytes: 100 << 20})
		r := newResolver(ctx, file.NewCoordinates("bypass3.zip", ""), limiter.charge())
		t.Cleanup(r.Cleanup)
		require.NoError(t, r.extract(ctx, archives.Zip{}, vr, nil))
		assert.ErrorContains(t, r.Truncated, "zip central directory exceeds memory limit")
	})
}

func TestExtract_zipCustomDecompressorsAndLimits(t *testing.T) {
	ctx := context.Background()

	// rawMethodZip writes a zip entry with an arbitrary compression method and raw payload bytes.
	writeRawEntry := func(t *testing.T, zw *zip.Writer, name string, method uint16, mode fs.FileMode, payload []byte) {
		t.Helper()
		zw.RegisterCompressor(method, func(w io.Writer) (io.WriteCloser, error) {
			return nopWriteCloser{w}, nil
		})
		hdr := &zip.FileHeader{Name: name, Method: method}
		if mode != 0 {
			hdr.SetMode(mode)
		}
		w, err := zw.CreateHeader(hdr)
		require.NoError(t, err)
		_, err = w.Write(payload)
		require.NoError(t, err)
	}

	// Minimal 10-byte zstd frame advertising a 512 MiB window (Window_Descriptor = 0x98).
	zstd512MFrame := []byte{0x28, 0xb5, 0x2f, 0xfd, 0x00, 0x98, 0x09, 0x00, 0x00, 'a'}

	t.Run("method-93 zstd 512 MiB window is rejected and valid sibling is still extracted", func(t *testing.T) {
		var buf bytes.Buffer
		zw := zip.NewWriter(&buf)
		writeRawEntry(t, zw, "huge-zstd.txt", archives.ZipMethodZstd, 0o644, zstd512MFrame)
		w, err := zw.Create("good.txt")
		require.NoError(t, err)
		_, err = w.Write([]byte("ok"))
		require.NoError(t, err)
		require.NoError(t, zw.Close())

		extracted, err := Extract(ctx, bytes.NewReader(buf.Bytes()), file.NewCoordinates("zstd.zip", ""), NewLimiter(Limits{MaxMemoryBytes: 4 << 20, MaxDiskBytes: 16 << 20}), nil)
		require.NoError(t, err)
		require.NotNil(t, extracted)
		t.Cleanup(extracted.Cleanup)

		assert.ErrorContains(t, extracted.Truncated, "huge-zstd.txt")
		locs, err := extracted.FilesByGlob("**/*")
		require.NoError(t, err)
		assert.Equal(t, []string{"/good.txt"}, localPaths(locs))
	})

	t.Run("corrupt method-95 XZ entry does not panic and valid sibling is still extracted", func(t *testing.T) {
		var buf bytes.Buffer
		zw := zip.NewWriter(&buf)
		writeRawEntry(t, zw, "bad-xz.txt", archives.ZipMethodXz, 0o644, []byte("not-valid-xz"))
		w, err := zw.Create("good.txt")
		require.NoError(t, err)
		_, err = w.Write([]byte("ok"))
		require.NoError(t, err)
		require.NoError(t, zw.Close())

		extracted, err := Extract(ctx, bytes.NewReader(buf.Bytes()), file.NewCoordinates("xz.zip", ""), nil, nil)
		require.NoError(t, err)
		require.NotNil(t, extracted)
		t.Cleanup(extracted.Cleanup)

		assert.ErrorContains(t, extracted.Truncated, "bad-xz.txt")
		locs, err := extracted.FilesByGlob("**/*")
		require.NoError(t, err)
		assert.Equal(t, []string{"/good.txt"}, localPaths(locs))
	})

	t.Run("excluded method-93 symlink is skipped before opening decompressor", func(t *testing.T) {
		var buf bytes.Buffer
		zw := zip.NewWriter(&buf)
		writeRawEntry(t, zw, "vendor/evil-link", archives.ZipMethodZstd, fs.ModeSymlink|0o777, zstd512MFrame)
		w, err := zw.Create("good.txt")
		require.NoError(t, err)
		_, err = w.Write([]byte("ok"))
		require.NoError(t, err)
		require.NoError(t, zw.Close())

		extracted, err := Extract(ctx, bytes.NewReader(buf.Bytes()), file.NewCoordinates("sym.zip", ""), NewLimiter(Limits{MaxMemoryBytes: 4 << 20, MaxDiskBytes: 16 << 20}), NewExclusions([]string{"**/vendor/**"}))
		require.NoError(t, err)
		require.NotNil(t, extracted)
		t.Cleanup(extracted.Cleanup)

		assert.NoError(t, extracted.Truncated)
		locs, err := extracted.FilesByGlob("**/*")
		require.NoError(t, err)
		assert.Equal(t, []string{"/good.txt"}, localPaths(locs))
	})

	t.Run("non-seekable zip near MaxMemoryBytes spills held bytes instead of truncating to zero", func(t *testing.T) {
		data := zipBytes(t, map[string]string{
			"a.txt": strings.Repeat("a", 8192),
			"b.txt": strings.Repeat("b", 8192),
		})
		// Memory fits the acquired archive (leaving < cdMem free) while disk has plenty of room.
		limits := Limits{MaxMemoryBytes: int64(len(data)) + 16, MaxDiskBytes: 1 << 20}
		extracted, err := Extract(ctx, unseekable{bytes.NewReader(data)}, file.NewCoordinates("stream.zip", ""), NewLimiter(limits), nil)
		require.NoError(t, err)
		require.NotNil(t, extracted)
		t.Cleanup(extracted.Cleanup)

		assert.NoError(t, extracted.Truncated)
		locs, err := extracted.FilesByGlob("**/*")
		require.NoError(t, err)
		assert.Equal(t, []string{"/a.txt", "/b.txt"}, localPaths(locs))
	})

	t.Run("WithZipOnly returns ErrInvalidZipFormat for truncated PK\\x03\\x04 zip", func(t *testing.T) {
		extracted, err := Extract(ctx, bytes.NewReader([]byte("PK\x03\x04truncated")), file.NewCoordinates("broken.jar", ""), nil, nil, WithZipOnly())
		assert.Nil(t, extracted)
		assert.ErrorIs(t, err, ErrInvalidZipFormat)
	})

	t.Run("dir-flagged symlink entry dispatches as TypeDir without opening body", func(t *testing.T) {
		var buf bytes.Buffer
		zw := zip.NewWriter(&buf)
		writeRawEntry(t, zw, "dir-linkX", archives.ZipMethodZstd, fs.ModeSymlink|0o777, zstd512MFrame)
		w, err := zw.Create("good.txt")
		require.NoError(t, err)
		_, err = w.Write([]byte("ok"))
		require.NoError(t, err)
		require.NoError(t, zw.Close())
		crafted := bytes.ReplaceAll(buf.Bytes(), []byte("dir-linkX"), []byte("dir-link/"))

		extracted, err := Extract(ctx, bytes.NewReader(crafted), file.NewCoordinates("dirsym.zip", ""), NewLimiter(Limits{MaxMemoryBytes: 4 << 20, MaxDiskBytes: 16 << 20}), nil)
		require.NoError(t, err)
		require.NotNil(t, extracted)
		t.Cleanup(extracted.Cleanup)

		assert.NoError(t, extracted.Truncated)
		locs, err := extracted.FilesByGlob("**/*")
		require.NoError(t, err)
		assert.Equal(t, []string{"/good.txt"}, localPaths(locs))
	})

	t.Run("symlink target accepts exact maxZipLinkTargetBytes and rejects maxZipLinkTargetBytes+1", func(t *testing.T) {
		var buf bytes.Buffer
		zw := zip.NewWriter(&buf)
		for name, n := range map[string]int{
			"exact-link": maxZipLinkTargetBytes,
			"over-link":  maxZipLinkTargetBytes + 1,
		} {
			hdr := &zip.FileHeader{Name: name, Method: zip.Store}
			hdr.SetMode(fs.ModeSymlink | 0o777)
			w, err := zw.CreateHeader(hdr)
			require.NoError(t, err)
			_, err = w.Write(bytes.Repeat([]byte("a"), n))
			require.NoError(t, err)
		}
		require.NoError(t, zw.Close())

		extracted, err := Extract(ctx, bytes.NewReader(buf.Bytes()), file.NewCoordinates("links.zip", ""), nil, nil)
		require.NoError(t, err)
		require.NotNil(t, extracted)
		t.Cleanup(extracted.Cleanup)

		assert.ErrorContains(t, extracted.Truncated, "over-link")
		assert.True(t, extracted.HasPath("/exact-link"))
		assert.False(t, extracted.HasPath("/over-link"))
	})

	t.Run("zstd window cap respects MaxMemoryBytes, MaxMemoryBytes==0 disk fallback, and held memory", func(t *testing.T) {
		assert.Equal(t, uint64(128<<20), zstdWindowCap(nil))

		lim := NewLimiter(Limits{MaxMemoryBytes: 4 << 20, MaxDiskBytes: -1})
		c := lim.charge()
		assert.Equal(t, uint64(4<<20), zstdWindowCap(c))
		require.True(t, c.memory(3<<20))
		assert.Equal(t, uint64(1<<20), zstdWindowCap(c))
		c.release()

		diskOnly := NewLimiter(Limits{MaxMemoryBytes: 0, MaxDiskBytes: 4 << 20})
		assert.Equal(t, uint64(4<<20), zstdWindowCap(diskOnly.charge()))
	})
}

type nopWriteCloser struct{ io.Writer }

func (nopWriteCloser) Close() error { return nil }

func TestExtract_WithZipOnlyRejectsDisguisedNonZip(t *testing.T) {
	ctx := context.Background()

	t.Run("rejects tar.gz disguised as .jar", func(t *testing.T) {
		extracted, err := Extract(ctx, bytes.NewReader(tarGzBytes(t, sampleFiles)), file.NewCoordinates("payload.jar", ""), nil, nil, WithZipOnly())
		assert.Nil(t, extracted)
		assert.ErrorIs(t, err, ErrNonZipFormat)
	})

	t.Run("rejects tar ending in a jar disguised as .jar", func(t *testing.T) {
		var tarBuf bytes.Buffer
		tw := tar.NewWriter(&tarBuf)
		jarData := zipBytes(t, sampleFiles)
		require.NoError(t, tw.WriteHeader(&tar.Header{Name: "a.jar", Mode: 0o644, Size: int64(len(jarData)), Typeflag: tar.TypeReg}))
		_, err := tw.Write(jarData)
		require.NoError(t, err)
		require.NoError(t, tw.Close())

		extracted, err := Extract(ctx, bytes.NewReader(tarBuf.Bytes()), file.NewCoordinates("payload.jar", ""), nil, nil, WithZipOnly())
		assert.Nil(t, extracted)
		assert.ErrorIs(t, err, ErrNonZipFormat)
	})

	t.Run("extracts real zip and stub-prefixed zip", func(t *testing.T) {
		sfx := append([]byte("#!/bin/sh\n"), zipBytes(t, sampleFiles)...)
		extracted, err := Extract(ctx, bytes.NewReader(sfx), file.NewCoordinates("app.jar", ""), nil, nil, WithZipOnly())
		require.NoError(t, err)
		require.NotNil(t, extracted)
		t.Cleanup(extracted.Cleanup)
		locs, err := extracted.FilesByGlob("**/*")
		require.NoError(t, err)
		assert.Equal(t, []string{"/dir/file2.txt", "/file1.txt"}, localPaths(locs))
	})
}

func TestExtract_corruptZipWrapsErrInvalidZipFormat(t *testing.T) {
	// Start from a valid 2-entry zip and corrupt the second CD entry signature so HasZipEndOfCentralDirectory
	// passes on the first CD header while klauspostzip.NewReader returns ErrFormat.
	data := zipBytes(t, sampleFiles)
	firstCD := bytes.Index(data, zipCDHeaderSignature)
	require.Greater(t, firstCD, 0)
	secondCD := bytes.Index(data[firstCD+4:], zipCDHeaderSignature)
	require.Greater(t, secondCD, 0)
	corrupt := slices.Clone(data)
	corrupt[firstCD+4+secondCD] = 0x00

	extracted, err := Extract(context.Background(), bytes.NewReader(corrupt), file.NewCoordinates("corrupt-sfx", ""), nil, nil)
	assert.Nil(t, extracted)
	assert.ErrorIs(t, err, ErrInvalidZipFormat)
}

// zeros is a reader of n zero bytes: the most compressible content there is.
func zeros(n int64) io.Reader {
	return io.LimitReader(zeroSource{}, n)
}

type zeroSource struct{}

func (zeroSource) Read(p []byte) (int, error) {
	clear(p)
	return len(p), nil
}

func TestExtract_decompressionBombIsBoundedByTheLimits(t *testing.T) {
	// 64 MiB of zeros compresses to a few hundred KiB. The declared size is never trusted: bytes are
	// charged as they land, so the limits hold whatever the archive claims
	const inflated = 64 << 20
	limits := Limits{MaxMemoryBytes: 1 << 20, MaxDiskBytes: 4 << 20}

	var zipBomb bytes.Buffer
	zw := zip.NewWriter(&zipBomb)
	w, err := zw.Create("bomb.bin")
	require.NoError(t, err)
	_, err = io.Copy(w, zeros(inflated))
	require.NoError(t, err)
	require.NoError(t, zw.Close())

	var tarBomb bytes.Buffer
	gw := gzip.NewWriter(&tarBomb)
	tw := tar.NewWriter(gw)
	require.NoError(t, tw.WriteHeader(&tar.Header{Name: "bomb.bin", Mode: 0o644, Size: inflated, Typeflag: tar.TypeReg}))
	_, err = io.Copy(tw, zeros(inflated))
	require.NoError(t, err)
	require.NoError(t, tw.Close())
	require.NoError(t, gw.Close())

	for name, data := range map[string][]byte{"bomb.zip": zipBomb.Bytes(), "bomb.tar.gz": tarBomb.Bytes()} {
		t.Run(name, func(t *testing.T) {
			require.Less(t, len(data), 1<<20, "the fixture must be a bomb: small on disk, huge inflated")
			ctx, root := scanContext(t)
			limiter := NewLimiter(limits)

			r, err := Extract(ctx, bytes.NewReader(data), file.NewCoordinates(name, ""), limiter, nil)
			require.NoError(t, err)
			require.NotNil(t, r)
			t.Cleanup(r.Cleanup)

			assert.Error(t, r.Truncated)
			locations, err := r.FilesByGlob("**/*")
			require.NoError(t, err)
			assert.Empty(t, locations, "the entry that did not fit is not cataloged in part")

			peakMemory, peakDisk := limiter.Peak()
			assert.LessOrEqual(t, peakMemory, limits.MaxMemoryBytes)
			assert.LessOrEqual(t, peakDisk, limits.MaxDiskBytes)

			r.Cleanup()
			assert.Empty(t, filesIn(t, root))
		})
	}
}

func TestExtract_entryCountBombIsBoundedByTheMemoryLimit(t *testing.T) {
	// every entry is a node in memory whatever the disk limit says, so a tiny archive of many entries
	// is bounded by the memory limit alone
	limits := Limits{MaxMemoryBytes: 1 << 20, MaxDiskBytes: -1}
	limiter := NewLimiter(limits)

	r, err := Extract(context.Background(), bytes.NewReader(manyEntryZip(t, 20_000)), file.NewCoordinates("many.zip", ""), limiter, nil)
	require.NoError(t, err)
	t.Cleanup(r.Cleanup)

	assert.Error(t, r.Truncated)
	assert.Less(t, r.entries, 20_000)
	assert.LessOrEqual(t, int64(nodeCount(r))*approxIndexBytesPerEntry, limits.MaxMemoryBytes+approxIndexBytesPerEntry,
		"nodes held must not exceed what the memory limit paid for")
	peakMemory, _ := limiter.Peak()
	assert.LessOrEqual(t, peakMemory, limits.MaxMemoryBytes)
}

func TestExtract_deepPathBombIsBoundedByTheMemoryLimit(t *testing.T) {
	// 100 entries whose names each imply 250 distinct directories would be 25,000 nodes; the implied
	// directories are charged as nodes, so the memory limit bounds them too
	files := map[string]string{}
	for i := range 100 {
		var b strings.Builder
		for j := range maxEntryNameDepth - 6 {
			fmt.Fprintf(&b, "%03d-%03d/", i, j)
		}
		b.WriteString("f")
		require.LessOrEqual(t, b.Len(), maxEntryNameBytes)
		files[b.String()] = "x"
	}
	limits := Limits{MaxMemoryBytes: 8 << 20, MaxDiskBytes: -1}
	limiter := NewLimiter(limits)

	r, err := Extract(context.Background(), bytes.NewReader(zipBytes(t, files)), file.NewCoordinates("deep.zip", ""), limiter, nil)
	require.NoError(t, err)
	t.Cleanup(r.Cleanup)

	assert.Error(t, r.Truncated)
	assert.LessOrEqual(t, int64(nodeCount(r))*approxIndexBytesPerEntry, limits.MaxMemoryBytes+approxIndexBytesPerEntry)
	peakMemory, _ := limiter.Peak()
	assert.LessOrEqual(t, peakMemory, limits.MaxMemoryBytes)
}

func TestExtract_locationsKeepTheTopLevelRealPath(t *testing.T) {
	data := zipBytes(t, map[string]string{"dir/hello.txt": "hello world"})

	// a top-level archive's coordinates, with FullPath unset or set to RealPath, name entries alike
	for _, archive := range []file.Coordinates{
		{RealPath: "/app.zip"},
		{RealPath: "/app.zip", FullPath: "/app.zip"},
	} {
		extracted, err := Extract(context.Background(), bytes.NewReader(data), archive, nil, nil)
		require.NoError(t, err)
		require.NotNil(t, extracted)
		t.Cleanup(extracted.Cleanup)

		locations, err := extracted.FilesByPath("dir/hello.txt")
		require.NoError(t, err)
		require.Len(t, locations, 1)
		assert.Equal(t, file.Coordinates{RealPath: "/app.zip", FullPath: "/app.zip!/dir/hello.txt"}, locations[0].Coordinates)
		assert.Equal(t, "/dir/hello.txt", locations[0].LocalPath())

		for _, loc := range []file.Location{
			locations[0],
			file.NewLocation("dir/hello.txt"),
			file.NewLocation("/dir/hello.txt"),
			file.NewLocationFromCoordinates(file.Coordinates{RealPath: "/app.zip", FullPath: "/app.zip!/dir/hello.txt"}),
		} {
			reader, err := extracted.FileContentsByLocation(loc)
			require.NoError(t, err, "location %s", loc)
			body, err := io.ReadAll(reader)
			require.NoError(t, err)
			assert.Equal(t, "hello world", string(body))

			metadata, err := extracted.FileMetadataByLocation(loc)
			require.NoError(t, err, "location %s", loc)
			assert.Equal(t, "/app.zip!/dir/hello.txt", metadata.Path)
		}

		_, err = extracted.FileContentsByLocation(file.NewLocationFromCoordinates(file.Coordinates{RealPath: "/other.zip", FullPath: "/other.zip!/dir/hello.txt"}))
		assert.Error(t, err, "an entry of another archive is not read from this one")
	}
}
