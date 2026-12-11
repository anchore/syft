package task

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha1"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/bmatcuk/doublestar/v4"
	"github.com/scylladb/go-set/strset"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/wagoodman/go-partybus"
	"github.com/wagoodman/go-progress"

	stereoscopeFile "github.com/anchore/stereoscope/pkg/file"
	"github.com/anchore/syft/internal/archive"
	"github.com/anchore/syft/internal/bus"
	"github.com/anchore/syft/internal/mimetype"
	"github.com/anchore/syft/internal/sbomsync"
	"github.com/anchore/syft/internal/testutils"
	"github.com/anchore/syft/internal/unknown"
	"github.com/anchore/syft/syft/artifact"
	"github.com/anchore/syft/syft/cataloging"
	"github.com/anchore/syft/syft/event"
	"github.com/anchore/syft/syft/event/monitor"
	"github.com/anchore/syft/syft/file"
	"github.com/anchore/syft/syft/pkg"
	"github.com/anchore/syft/syft/sbom"
)

// dirTestResolver is a minimal file.Resolver over a directory. FilesByMIMEType sniffs each file's
// content as a real resolver does; FileContentsByLocation opens the file, which is random-access.
type dirTestResolver struct {
	file.Resolver
	dir  string
	fsid string
}

// streamingDirResolver is dirTestResolver handing out plain streams, so an archive's own bytes must be
// held in memory or written to disk rather than read in place.
type streamingDirResolver struct {
	dirTestResolver
}

func (d streamingDirResolver) FileContentsByLocation(loc file.Location) (io.ReadCloser, error) {
	f, err := d.dirTestResolver.FileContentsByLocation(loc)
	if err != nil {
		return nil, err
	}
	return struct {
		io.Reader
		io.Closer
	}{f, f}, nil
}

// panickingDirResolver is dirTestResolver whose reads of one file panic, standing in for a decoder
// that panics on hostile bytes.
type panickingDirResolver struct {
	dirTestResolver
	path string
}

func (d panickingDirResolver) FileContentsByLocation(loc file.Location) (io.ReadCloser, error) {
	if loc.RealPath == d.path {
		return io.NopCloser(panicReader{}), nil
	}
	return d.dirTestResolver.FileContentsByLocation(loc)
}

type panicReader struct{}

func (panicReader) Read([]byte) (int, error) { panic("decoder blew up") }

func Test_archiveCataloger_aPanicCostsOnlyThatArchive(t *testing.T) {
	rootDir := t.TempDir()
	for _, name := range []string{"bad.zip", "good.zip"} {
		require.NoError(t, os.WriteFile(filepath.Join(rootDir, name), testutils.Zip(t, map[string][]byte{"a.txt": []byte("a")}), 0o600))
	}

	var seen []string
	tsk := newTestTask(t, cataloging.DefaultArchiveSearchConfig().WithMaxDepth(1), capturingTask(t, &seen, nil))

	resolver := panickingDirResolver{dirTestResolver: dirTestResolver{dir: rootDir}, path: "/bad.zip"}
	err := tsk.Execute(context.Background(), resolver, sbomsync.NewBuilder(newTestSBOM()))

	// a coordinate error becomes an unknown; a plain error (or an escaped panic) would fail the scan
	coordErrs, remaining := unknown.ExtractCoordinateErrors(err)
	require.NoError(t, remaining)
	require.Len(t, coordErrs, 1)
	assert.Equal(t, "/bad.zip", coordErrs[0].Coordinates.RealPath)
	assert.EqualError(t, coordErrs[0].Reason, "panic while cataloging archive: decoder blew up", "no stack trace in the SBOM-bound reason")
	assert.Equal(t, []string{"/good.zip"}, seen, "the sibling is still cataloged")
}

func newTestTask(t *testing.T, cfg cataloging.ArchiveSearchConfig, subPipeline ...Task) Task {
	t.Helper()
	tsk := NewArchiveCatalogerTask(cfg, cataloging.UnknownsConfig{}, subPipeline, nil, nil)
	require.NotNil(t, tsk)
	return tsk
}

// newLimitedTestTask builds the task with the limiter's own limits, where zero forbids the resource.
func newLimitedTestTask(t *testing.T, maxDepth int, limits archive.Limits, subPipeline ...Task) Task {
	t.Helper()
	tsk := newArchiveCatalogerTask(maxDepth, limits, false, subPipeline, nil, nil)
	require.NotNil(t, tsk)
	return tsk
}

func newTestSBOM() *sbom.SBOM {
	return &sbom.SBOM{Artifacts: sbom.Artifacts{Packages: pkg.NewCollection()}}
}

func countingTask(ran *int) Task {
	return NewTask("count-runs", func(_ context.Context, _ file.Resolver, _ sbomsync.Builder) error {
		*ran++
		return nil
	})
}

// capturingTask records the virtual path of every archive the sub-pipeline is run against and how many
// files its resolver holds.
func capturingTask(t *testing.T, seen *[]string, fileCounts *map[string]int) Task {
	return NewTask("capture", func(ctx context.Context, r file.Resolver, _ sbomsync.Builder) error {
		trav := archive.TraversalFromContext(ctx)
		require.NotNil(t, trav)
		*seen = append(*seen, archive.VirtualPath(trav.Location))
		if fileCounts != nil {
			locs, err := r.FilesByGlob("**")
			require.NoError(t, err)
			(*fileCounts)[archive.VirtualPath(trav.Location)] = len(locs)
		}
		return nil
	})
}

func Test_archiveCataloger_truncationStillCatalogs(t *testing.T) {
	// reaching a limit is a truncation, not a failure: the sub-pipeline still runs over what was stored
	big := bytes.Repeat([]byte("x"), 4096)
	outerZip := testutils.Zip(t, map[string][]byte{
		"a/small.txt": []byte("small"),
		"b/big.txt":   big,
	})

	rootDir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(rootDir, "outer.zip"), outerZip, 0o600))

	// nothing is held in memory, so each entry is charged to disk: small.txt lands, big.txt is refused
	limits := archive.Limits{MaxMemoryBytes: 0, MaxDiskBytes: 6000}

	var seen []string
	fileCounts := map[string]int{}
	tsk := newLimitedTestTask(t, 1, limits, capturingTask(t, &seen, &fileCounts))

	s := newTestSBOM()
	err := tsk.Execute(context.Background(), dirTestResolver{dir: rootDir}, sbomsync.NewBuilder(s))

	require.NoError(t, err, "a truncated extraction must not fail the scan")
	assert.Equal(t, []string{"/outer.zip"}, seen, "the sub-pipeline must run over the partial contents")
	assert.Equal(t, 1, fileCounts["/outer.zip"], "only the entry stored before the limit is visible")

	reasons, ok := s.Artifacts.Unknowns[file.NewCoordinates("/outer.zip", "")]
	require.True(t, ok, "the truncation must be recorded against the archive; got %v", s.Artifacts.Unknowns)
	require.Len(t, reasons, 1)
	assert.Contains(t, reasons[0], "archive cataloged from part of its contents")
	assert.Contains(t, reasons[0], ArchiveCatalogerTaskName, "the unknown names the task that recorded it")
}

func Test_archiveCataloger_aDamagedEntryCostsOnlyThatEntry(t *testing.T) {
	rootDir := t.TempDir()
	// entry data overwritten but headers and end-of-central-directory intact: detected as an archive,
	// and data.bin fails when it is read. ok.txt comes after it and is intact.
	corrupt := testutils.Zip(t, map[string][]byte{"data.bin": incompressible(4096), "ok.txt": []byte("ok")})
	require.Greater(t, len(corrupt), 1024)
	for i := 100; i < 600; i++ {
		corrupt[i] ^= 0xff
	}
	require.NoError(t, os.WriteFile(filepath.Join(rootDir, "corrupt.zip"), corrupt, 0o600))

	var seen []string
	fileCounts := map[string]int{}
	tsk := newTestTask(t, cataloging.DefaultArchiveSearchConfig().WithMaxDepth(1), capturingTask(t, &seen, &fileCounts))

	s := newTestSBOM()
	require.NoError(t, tsk.Execute(context.Background(), dirTestResolver{dir: rootDir}, sbomsync.NewBuilder(s)))

	assert.Equal(t, []string{"/corrupt.zip"}, seen, "the archive is still cataloged")
	assert.Equal(t, 1, fileCounts["/corrupt.zip"], "from the entries that could be read")
	reasons := s.Artifacts.Unknowns[file.NewCoordinates("/corrupt.zip", "")]
	require.Len(t, reasons, 1)
	assert.Contains(t, reasons[0], `entry "data.bin" could not be read`)
}

func Test_NewArchiveCatalogerTask_gating(t *testing.T) {
	someTask := NewTask("noop", func(_ context.Context, _ file.Resolver, _ sbomsync.Builder) error { return nil })

	tests := []struct {
		name        string
		cfg         cataloging.ArchiveSearchConfig
		subPipeline []Task
		wantTask    bool
	}{
		{
			name:        "disabled at depth 0",
			cfg:         cataloging.DefaultArchiveSearchConfig(),
			subPipeline: []Task{someTask},
		},
		{
			name:        "no sub-pipeline",
			cfg:         cataloging.DefaultArchiveSearchConfig().WithMaxDepth(2),
			subPipeline: nil,
		},
		{
			name:        "enabled",
			cfg:         cataloging.DefaultArchiveSearchConfig().WithMaxDepth(2),
			subPipeline: []Task{someTask},
			wantTask:    true,
		},
		{
			name:        "enabled at negative depth",
			cfg:         cataloging.DefaultArchiveSearchConfig().WithMaxDepth(-1),
			subPipeline: []Task{someTask},
			wantTask:    true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := NewArchiveCatalogerTask(tt.cfg, cataloging.UnknownsConfig{}, tt.subPipeline, nil, nil)
			if tt.wantTask {
				require.NotNil(t, got)
				assert.Equal(t, ArchiveCatalogerTaskName, got.Name())
				return
			}
			assert.Nil(t, got)
		})
	}
}

func Test_archiveCataloger_depthStopsAtTheCeiling(t *testing.T) {
	// "unbounded" must still end, or a zip quine or recursive bomb runs forever, and a configured depth
	// past the ceiling must too, or the SBOM holds chains no decoder accepts back
	chain := testutils.Zip(t, map[string][]byte{"deep.txt": []byte("deep")})
	for range archive.MaxDepth + 4 {
		chain = testutils.Zip(t, map[string][]byte{"n.zip": chain})
	}
	rootDir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(rootDir, "outer.zip"), chain, 0o600))

	for _, depth := range []int{-1, archive.MaxDepth + 2} {
		t.Run(fmt.Sprint(depth), func(t *testing.T) {
			var seen []string
			tsk := newTestTask(t, cataloging.DefaultArchiveSearchConfig().WithMaxDepth(depth), capturingTask(t, &seen, nil))
			_ = tsk.Execute(context.Background(), dirTestResolver{dir: rootDir}, sbomsync.NewBuilder(newTestSBOM()))

			assert.Len(t, seen, archive.MaxDepth)
		})
	}
}

func Test_archiveCataloger_anArchiveIdenticalToAnAncestorIsNotEntered(t *testing.T) {
	// a zip quine contains itself. Building one is impractical, so the walk is started as if it were
	// already inside an archive with these exact bytes, which is the state a quine reaches one level down
	outerZip := testutils.Zip(t, map[string][]byte{"a.txt": []byte("a")})
	rootDir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(rootDir, "outer.zip"), outerZip, 0o600))

	var ran int
	c := newTestCataloger(-1, archive.NewLimiter(archive.Limits{MaxMemoryBytes: -1, MaxDiskBytes: -1}), countingTask(&ran))
	sum := sha1.Sum(outerZip)
	c.ancestors = []file.Digest{{Algorithm: "sha1", Value: hex.EncodeToString(sum[:])}}

	s := newTestSBOM()
	require.NoError(t, c.catalog(context.Background(), dirTestResolver{dir: rootDir}, 0, sbomsync.NewBuilder(s)))

	assert.Zero(t, ran, "the sub-pipeline must not run inside a repeat of an ancestor")
	reasons := s.Artifacts.Unknowns[file.NewCoordinates("/outer.zip", "")]
	require.Len(t, reasons, 1)
	assert.Contains(t, reasons[0], "identical to an archive that contains it")
	assert.Len(t, c.ancestors, 1, "the walk leaves the ancestor stack as it found it")
}

func Test_archiveCataloger_stopsWhenTheContextIsCancelled(t *testing.T) {
	rootDir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(rootDir, "outer.zip"), testutils.Zip(t, map[string][]byte{"a.txt": []byte("a")}), 0o600))

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	var ran int
	tsk := newTestTask(t, cataloging.DefaultArchiveSearchConfig().WithMaxDepth(1), countingTask(&ran))
	err := tsk.Execute(ctx, dirTestResolver{dir: rootDir}, sbomsync.NewBuilder(newTestSBOM()))

	require.ErrorIs(t, err, context.Canceled)
	assert.Zero(t, ran)
}

func Test_archiveCataloger_decompressionBudgetIsSharedByATreeAndFreshPerTopLevelArchive(t *testing.T) {
	// a recursive bomb fits the limits one level at a time, so what bounds it is the total decompressed
	// under one top-level archive
	origRatio, origFloor := archiveTreeRatio, archiveTreeFloorBytes
	archiveTreeRatio, archiveTreeFloorBytes = 0, 100_000
	t.Cleanup(func() { archiveTreeRatio, archiveTreeFloorBytes = origRatio, origFloor })

	zeros := make([]byte, 60_000)
	nested := testutils.Zip(t, map[string][]byte{"zeros.bin": zeros})
	rootDir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(rootDir, "bomb.zip"), testutils.Zip(t, map[string][]byte{"a.zip": nested, "b.zip": nested}), 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(rootDir, "sibling.zip"), testutils.Zip(t, map[string][]byte{"zeros.bin": zeros}), 0o600))

	var seen []string
	fileCounts := map[string]int{}
	tsk := newTestTask(t, cataloging.DefaultArchiveSearchConfig().WithMaxDepth(2), capturingTask(t, &seen, &fileCounts))
	s := newTestSBOM()
	require.NoError(t, tsk.Execute(context.Background(), dirTestResolver{dir: rootDir}, sbomsync.NewBuilder(s)))

	assert.Equal(t, 1, fileCounts["/bomb.zip:a.zip"], "the first nested archive fits the tree's budget")
	assert.Equal(t, 0, fileCounts["/bomb.zip:b.zip"], "the second does not: the budget is shared, not per archive")
	reasons := s.Artifacts.Unknowns[file.Coordinates{RealPath: "/bomb.zip", FullPath: "/bomb.zip!/b.zip"}]
	require.Len(t, reasons, 1)
	assert.Contains(t, reasons[0], "possible decompression bomb")
	assert.Equal(t, 1, fileCounts["/sibling.zip"], "another top-level archive starts with a fresh budget")
}

func Test_archiveCataloger_noSelfContainsEdge(t *testing.T) {
	// a jar java cannot identify records an unknown at its own coordinates; that must not turn into
	// "x.jar CONTAINS x.jar", which a graph walker would loop on
	rootDir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(rootDir, "x.jar"), testutils.Zip(t, map[string][]byte{"readme.txt": []byte("no manifest")}), 0o600))

	tsk := newTestTask(t, cataloging.DefaultArchiveSearchConfig().WithMaxDepth(1), javaTask(), fileMetadataTask())
	s := newTestSBOM()
	s.Artifacts.FileMetadata = map[file.Coordinates]file.Metadata{}
	_ = tsk.Execute(context.Background(), dirTestResolver{dir: rootDir}, sbomsync.NewBuilder(s))
	withArchiveContains(t, s)

	require.Contains(t, s.Artifacts.Unknowns, file.NewCoordinates("/x.jar", ""), "the fixture must reproduce the unknown")
	var contains int
	for _, rel := range s.Relationships {
		if rel.Type != artifact.ContainsRelationship {
			continue
		}
		contains++
		assert.NotEqual(t, rel.From.ID(), rel.To.ID(), "self-referential CONTAINS edge: %+v", rel)
	}
	assert.Positive(t, contains, "the archive still contains its files")
}

func Test_NewArchiveContainsTask(t *testing.T) {
	// a file within an archive is contained only when the SBOM describes it, as a file at the scan root is
	// listed only then; an executable no package owns is recorded whatever the file selection
	in := func(fullPath string) file.Coordinates {
		return file.Coordinates{RealPath: "/outer.tar", FileSystemID: "layer", FullPath: fullPath}
	}
	outer := file.NewCoordinates("/outer.tar", "layer")
	jar := in("/outer.tar!/lib/app.jar")
	manifest := in("/outer.tar!/lib/app.jar!/META-INF/MANIFEST.MF")
	unknownExe := in("/outer.tar!/bin/setup.exe")

	s := newTestSBOM()
	s.Artifacts.FileMetadata = map[file.Coordinates]file.Metadata{manifest: {}, file.NewCoordinates("/loose.txt", "layer"): {}}
	s.Artifacts.Executables = map[file.Coordinates]file.Executable{in("/outer.tar!/bin/tool"): {}}
	s.Artifacts.Unknowns = map[file.Coordinates][]string{unknownExe: {"no package identified in executable file"}}

	withArchiveContains(t, s)

	type edge struct{ from, to file.Coordinates }
	var edges []edge
	for _, r := range s.Relationships {
		assert.Equal(t, artifact.ContainsRelationship, r.Type)
		edges = append(edges, edge{r.From.(file.Coordinates), r.To.(file.Coordinates)})
	}
	assert.ElementsMatch(t, []edge{
		{jar, manifest},
		{outer, jar}, // the jar is not described itself, but is on the way to what is
		{outer, unknownExe},
	}, edges)
}

func Test_NewArchiveCatalogerTask_dropsItselfFromSubPipeline(t *testing.T) {
	// a copy of itself in the sub-pipeline would process every nesting level twice
	cfg := cataloging.DefaultArchiveSearchConfig().WithMaxDepth(2)

	innerZip := testutils.Zip(t, map[string][]byte{"leaf.txt": []byte("leaf")})
	outerZip := testutils.Zip(t, map[string][]byte{"nested/inner.zip": innerZip})
	rootDir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(rootDir, "outer.zip"), outerZip, 0o600))

	var ran int
	countTask := countingTask(&ran)

	poisoned := []Task{countTask, NewArchiveCatalogerTask(cfg, cataloging.UnknownsConfig{}, []Task{countTask}, nil, nil)}
	require.NotNil(t, poisoned[1])

	tsk := newTestTask(t, cfg, poisoned...)
	require.NoError(t, tsk.Execute(context.Background(), dirTestResolver{dir: rootDir}, sbomsync.NewBuilder(newTestSBOM())))

	assert.Equal(t, 2, ran, "two archives, one sub-pipeline task each")

	t.Run("a sub-pipeline of nothing but itself yields no task", func(t *testing.T) {
		only := []Task{NewArchiveCatalogerTask(cfg, cataloging.UnknownsConfig{}, []Task{countTask}, nil, nil)}
		assert.Nil(t, NewArchiveCatalogerTask(cfg, cataloging.UnknownsConfig{}, only, nil, nil))
	})
}

func Test_archiveCataloger_nestedArchivesKeepTheLayerFileSystemID(t *testing.T) {
	// extracted files keep the layer digest as their FileSystemID at every level; the nesting chain
	// rides on the traversal's VirtualPath and the coordinate's FullPath
	innerZip := testutils.Zip(t, map[string][]byte{"leaf.txt": []byte("leaf")})
	outerZip := testutils.Zip(t, map[string][]byte{"nested/inner.zip": innerZip})

	rootDir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(rootDir, "outer.zip"), outerZip, 0o600))

	const layerDigest = "sha256:1111111111111111111111111111111111111111111111111111111111111111"

	var chains, fsids []string
	captureTask := NewTask("capture-fsid", func(ctx context.Context, _ file.Resolver, _ sbomsync.Builder) error {
		trav := archive.TraversalFromContext(ctx)
		require.NotNil(t, trav)
		chains = append(chains, archive.VirtualPath(trav.Location))
		fsids = append(fsids, trav.Location.FileSystemID)
		return nil
	})

	tsk := newTestTask(t, cataloging.DefaultArchiveSearchConfig().WithMaxDepth(2), captureTask)
	require.NoError(t, tsk.Execute(context.Background(), dirTestResolver{dir: rootDir, fsid: layerDigest}, sbomsync.NewBuilder(newTestSBOM())))

	assert.Equal(t, []string{layerDigest, layerDigest}, fsids)
	assert.ElementsMatch(t, []string{"/outer.zip", "/outer.zip:nested/inner.zip"}, chains)
}

// twoLayerResolver reports the same archive path under two filesystem ids with different content, as an
// all-layers image scan does for an archive rewritten in a later layer.
type twoLayerResolver struct {
	file.Resolver
	path      string
	contentBy map[string][]byte
}

func Test_archiveCataloger_sameArchivePathInTwoLayersDoesNotCollide(t *testing.T) {
	resolver := twoLayerResolver{
		path: "/app/bundle.zip",
		contentBy: map[string][]byte{
			"layer-one": testutils.Zip(t, map[string][]byte{"lib/config.json": []byte(`{"v":1}`)}),
			"layer-two": testutils.Zip(t, map[string][]byte{"lib/config.json": []byte(`{"v":2}`)}),
		},
	}

	var chains []string
	fileTask := NewTask("record-files", func(ctx context.Context, r file.Resolver, builder sbomsync.Builder) error {
		trav := archive.TraversalFromContext(ctx)
		require.NotNil(t, trav)
		chains = append(chains, trav.Location.FileSystemID)

		locs, err := r.FilesByGlob("**")
		require.NoError(t, err)
		metadata := map[file.Coordinates]file.Metadata{}
		for _, loc := range locs {
			metadata[loc.Coordinates] = file.Metadata{Path: loc.RealPath}
		}
		builder.(sbomsync.Accessor).WriteToSBOM(func(s *sbom.SBOM) {
			s.Artifacts.FileMetadata = metadata
		})
		return nil
	})

	tsk := newTestTask(t, cataloging.DefaultArchiveSearchConfig().WithMaxDepth(1), fileTask)

	s := &sbom.SBOM{Artifacts: sbom.Artifacts{
		Packages:     pkg.NewCollection(),
		FileMetadata: map[file.Coordinates]file.Metadata{},
	}}
	require.NoError(t, tsk.Execute(context.Background(), resolver, sbomsync.NewBuilder(s)))

	assert.ElementsMatch(t, []string{"layer-one", "layer-two"}, chains)
	// the tables are keyed by Coordinates, so a collision is a silently missing entry
	assert.Len(t, s.Artifacts.FileMetadata, 2)
}

func Test_archiveCataloger_subPipelineFailureIsRecordedAsAnUnknown(t *testing.T) {
	// runSubPipeline bypasses RunTask, where the coordinate-error to unknown conversion lives
	outerZip := testutils.Zip(t, map[string][]byte{"lib/broken.json": []byte("{")})
	rootDir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(rootDir, "outer.zip"), outerZip, 0o600))

	cfg := cataloging.DefaultArchiveSearchConfig().WithMaxDepth(1)

	t.Run("a coordinate error keeps the coordinates the cataloger named", func(t *testing.T) {
		failing := NewTask("failing-cataloger", func(_ context.Context, r file.Resolver, _ sbomsync.Builder) error {
			locs, err := r.FilesByGlob("**")
			require.NoError(t, err)
			require.NotEmpty(t, locs)
			var errs error
			for _, loc := range locs {
				errs = unknown.Append(errs, loc, errors.New("unable to parse"))
			}
			return errs
		})

		tsk := newTestTask(t, cfg, failing)
		s := newTestSBOM()
		require.NoError(t, tsk.Execute(context.Background(), dirTestResolver{dir: rootDir}, sbomsync.NewBuilder(s)),
			"a cataloger failing inside an archive must not fail the archive or the scan")

		require.Len(t, s.Artifacts.Unknowns, 1)
		for coords, reasons := range s.Artifacts.Unknowns {
			assert.Equal(t, "/outer.zip!/lib/broken.json", coords.FullNestedPath(), "the inner coordinates must survive the merge")
			assert.Equal(t, "/outer.zip", coords.RealPath, "and must be addressable per archive")
			assert.Equal(t, []string{"failing-cataloger: unable to parse"}, reasons)
		}
	})

	t.Run("an error with no coordinates is attributed to the archive", func(t *testing.T) {
		failing := NewTask("bare-error-cataloger", func(_ context.Context, _ file.Resolver, _ sbomsync.Builder) error {
			return errors.New("cataloger blew up")
		})

		tsk := newTestTask(t, cfg, failing)
		s := newTestSBOM()
		require.NoError(t, tsk.Execute(context.Background(), dirTestResolver{dir: rootDir}, sbomsync.NewBuilder(s)))

		require.Len(t, s.Artifacts.Unknowns, 1)
		reasons, ok := s.Artifacts.Unknowns[file.NewCoordinates("/outer.zip", "")]
		require.True(t, ok, "an error with no location of its own belongs to the containing archive")
		assert.Equal(t, []string{"bare-error-cataloger: cataloger blew up"}, reasons)
	})

	t.Run("a panicking cataloger is recovered and recorded", func(t *testing.T) {
		panicking := NewTask("panicking-cataloger", func(_ context.Context, _ file.Resolver, _ sbomsync.Builder) error {
			panic("nope")
		})

		tsk := newTestTask(t, cfg, panicking)
		s := newTestSBOM()
		require.NoError(t, tsk.Execute(context.Background(), dirTestResolver{dir: rootDir}, sbomsync.NewBuilder(s)),
			"a panic inside an archive must not fail the scan")

		reasons, ok := s.Artifacts.Unknowns[file.NewCoordinates("/outer.zip", "")]
		require.True(t, ok)
		require.Len(t, reasons, 1)
		assert.Equal(t, "panicking-cataloger: panic: nope", reasons[0])
	})
}

func Test_archiveCataloger_subPipelineUnknownsAreAddedNotReplaced(t *testing.T) {
	outerZip := testutils.Zip(t, map[string][]byte{"lib/thing.json": []byte("{}")})
	rootDir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(rootDir, "outer.zip"), outerZip, 0o600))

	preexisting := file.Coordinates{RealPath: "/outer.zip", FullPath: "/outer.zip!/lib/thing.json"}
	writer := NewTask("scratch-writer", func(_ context.Context, _ file.Resolver, builder sbomsync.Builder) error {
		builder.(sbomsync.Accessor).WriteToSBOM(func(s *sbom.SBOM) {
			if s.Artifacts.Unknowns == nil {
				s.Artifacts.Unknowns = map[file.Coordinates][]string{}
			}
			s.Artifacts.Unknowns[preexisting] = append(s.Artifacts.Unknowns[preexisting], "recorded by the cataloger itself")
		})
		return nil
	})
	failing := NewTask("failing-cataloger", func(_ context.Context, _ file.Resolver, _ sbomsync.Builder) error {
		return errors.New("boom")
	})

	tsk := newTestTask(t, cataloging.DefaultArchiveSearchConfig().WithMaxDepth(1), writer, failing)
	s := newTestSBOM()
	require.NoError(t, tsk.Execute(context.Background(), dirTestResolver{dir: rootDir}, sbomsync.NewBuilder(s)))

	assert.Equal(t, []string{"recorded by the cataloger itself"}, s.Artifacts.Unknowns[preexisting])
	assert.Equal(t, []string{"failing-cataloger: boom"}, s.Artifacts.Unknowns[file.NewCoordinates("/outer.zip", "")])
}

func Test_archiveCataloger_limitsFallWhenAnArchiveIsReleased(t *testing.T) {
	entry := bytes.Repeat([]byte("z"), 400)
	entries := map[string][]byte{}
	for i := range 5 {
		entries[fmt.Sprintf("e%d.bin", i)] = entry
	}

	rootDir := t.TempDir()
	for _, name := range []string{"one.zip", "two.zip"} {
		require.NoError(t, os.WriteFile(filepath.Join(rootDir, name), testutils.Zip(t, entries), 0o600))
	}

	// room in memory for one archive's entries and their index cost, not for two at once
	limiter := archive.NewLimiter(archive.Limits{MaxMemoryBytes: 20000, MaxDiskBytes: 0})

	// sampled while the archive is still held
	var extracted []int
	var peakMemory int64
	sample := NewTask("sample", func(_ context.Context, r file.Resolver, _ sbomsync.Builder) error {
		locs, err := r.FilesByGlob("**")
		require.NoError(t, err)
		extracted = append(extracted, len(locs))
		if mem, _ := limiter.InUse(); mem > peakMemory {
			peakMemory = mem
		}
		return nil
	})

	c := newTestCataloger(1, limiter, sample)
	require.NoError(t, c.catalog(context.Background(), dirTestResolver{dir: rootDir}, 0, sbomsync.NewBuilder(newTestSBOM())))

	assert.Equal(t, []int{5, 5}, extracted,
		"both archives must extract in full: the first is released before the second is admitted")
	assert.Positive(t, peakMemory, "entries within the memory limit are held in memory")

	mem, disk := limiter.InUse()
	assert.Zero(t, mem, "the memory limit must fall back to nothing once the walk unwinds")
	assert.Zero(t, disk, "and so must the disk limit")
}

func newTestCataloger(maxDepth int, limiter *archive.Limiter, subPipeline ...Task) *archiveCataloger {
	return &archiveCataloger{
		maxDepth: maxDepth,
		pkgTasks: subPipeline,
		limiter:  limiter,
		progress: bus.StartCatalogerTask(context.Background(), archiveCatalogerProgressInfo(), -1, ""),
	}
}

func Test_archiveCataloger_archiveWhoseOwnBytesExceedTheDiskLimitIsSkipped(t *testing.T) {
	// a streamed archive's own bytes must be placed before it can be opened; when they do not fit on
	// disk the archive is skipped rather than waited for, and a sibling that fits is cataloged in full
	oversized := testutils.Zip(t, map[string][]byte{"payload.bin": incompressible(8000)})
	small := testutils.Zip(t, map[string][]byte{"ok.txt": []byte("ok")})

	rootDir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(rootDir, "oversized.zip"), oversized, 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(rootDir, "small.zip"), small, 0o600))

	// room for the small archive's bytes, its one entry and that entry's index cost
	diskLimit := int64(len(small)) + 3000
	require.Greater(t, int64(len(oversized)), diskLimit, "the fixture must actually exceed the limit")

	limits := archive.Limits{MaxMemoryBytes: 0, MaxDiskBytes: diskLimit}

	var seen []string
	fileCounts := map[string]int{}
	tsk := newLimitedTestTask(t, 1, limits, capturingTask(t, &seen, &fileCounts))

	s := newTestSBOM()
	require.NoError(t, tsk.Execute(context.Background(), streamingDirResolver{dirTestResolver{dir: rootDir}}, sbomsync.NewBuilder(s)),
		"reaching a limit must not fail the scan")

	assert.Equal(t, []string{"/small.zip"}, seen, "the oversized archive is skipped and the sibling is still cataloged")
	assert.Equal(t, 1, fileCounts["/small.zip"])

	reasons := s.Artifacts.Unknowns[file.NewCoordinates("/oversized.zip", "")]
	require.Len(t, reasons, 1, "the skip must be recorded against the archive; got %v", s.Artifacts.Unknowns)
	assert.Contains(t, reasons[0], "archive skipped")
}

func Test_archiveCataloger_discoverArchivesSelectsTarFamily(t *testing.T) {
	marker := map[string][]byte{"nested/marker.txt": []byte("hello")}

	scanDir := t.TempDir()
	for name, body := range map[string][]byte{
		"bundle.tar.gz": testutils.TarGz(t, marker),
		"bundle.tgz":    testutils.TarGz(t, marker),
		"bundle.tar":    testutils.Tar(t, marker),
		"bundle.zip":    testutils.Zip(t, marker),
		"notes.txt":     []byte("not an archive at all"),
	} {
		require.NoError(t, os.WriteFile(filepath.Join(scanDir, name), body, 0o600))
	}

	var seen []string
	fileCounts := map[string]int{}
	tsk := newTestTask(t, cataloging.DefaultArchiveSearchConfig().WithMaxDepth(1), capturingTask(t, &seen, &fileCounts))
	require.NoError(t, tsk.Execute(context.Background(), dirTestResolver{dir: scanDir}, sbomsync.NewBuilder(newTestSBOM())))

	assert.ElementsMatch(t, []string{"/bundle.tar.gz", "/bundle.tgz", "/bundle.tar", "/bundle.zip"}, seen,
		"every tar-family archive must be reached, and the plain text file must not be")
	for _, archivePath := range seen {
		assert.Equal(t, 1, fileCounts[archivePath], "%s must have been extracted", archivePath)
	}

	t.Run("the MIME types the tar family is sniffed as are in the set discovery asks for", func(t *testing.T) {
		for _, mt := range []string{"application/x-tar", "application/gzip", "application/x-gtar", "application/zip"} {
			assert.True(t, mimetype.ArchiveMIMETypeSet.Has(mt), "%s must be a candidate archive type", mt)
		}
	})
}

type recordingPublisher struct {
	events []partybus.Event
}

func Test_archiveCatalogerTask_publishesOneProgressRowPerCataloger(t *testing.T) {
	// a consumer keying rows by ID (as the syft CLI does) replaces a republished row and never sees it
	// complete, so each cataloger keeps to the one row it already owns
	inner := testutils.Zip(t, map[string][]byte{"inner/file.txt": []byte("hello")})
	scanDir := t.TempDir()
	for _, name := range []string{"one.zip", "two.zip"} {
		require.NoError(t, os.WriteFile(filepath.Join(scanDir, name), inner, 0o600))
	}

	publisher := &recordingPublisher{}
	bus.Set(publisher)
	t.Cleanup(func() { bus.Set(nil) })

	// the archive row's stage as each archive's sub-pipeline starts: the previous archive is done by then,
	// so the row must read the walk's own count rather than anything a nested cataloger left behind
	var rows []*monitor.TaskProgress
	var stageAtEntry []string
	noisy := NewTask("noisy", func(ctx context.Context, _ file.Resolver, _ sbomsync.Builder) error {
		stageAtEntry = append(stageAtEntry, publisher.events[0].Value.(progress.StagedProgressable).Stage())
		p := bus.StartCatalogerTask(ctx, monitor.GenericTask{ID: "noisy"}, 3, "")
		rows = append(rows, p)
		p.AtomicStage.Set("working on something")
		p.Add(3)
		p.SetCompleted()
		return nil
	})

	tsk := newTestTask(t, cataloging.DefaultArchiveSearchConfig().WithMaxDepth(1), noisy)
	require.NoError(t, tsk.Execute(context.Background(), dirTestResolver{dir: scanDir}, sbomsync.NewBuilder(newTestSBOM())))

	var started []string
	for _, e := range publisher.events {
		if e.Type != event.CatalogerTaskStarted {
			continue
		}
		info, ok := e.Source.(monitor.GenericTask)
		require.True(t, ok, "expected a generic task as the event source")
		started = append(started, info.ID)
	}

	assert.Equal(t, []string{ArchiveCatalogerTaskName, "noisy"}, started,
		"each cataloger publishes one row, however many archives the walk enters")

	require.Len(t, rows, 2, "the sub-pipeline ran once per archive")
	assert.Same(t, rows[0], rows[1], "both runs must report into the one row that cataloger owns")
	assert.Equal(t, int64(6), rows[0].Current(), "what every run found is counted onto that row")

	require.Len(t, publisher.events, 2)
	prog, ok := publisher.events[0].Value.(progress.StagedProgressable)
	require.True(t, ok)
	assert.ErrorIs(t, prog.Error(), progress.ErrCompleted, "the row must be completed, or a waiting consumer never finishes")
	assert.Equal(t, int64(2), prog.Current(), "the archive row counts every archive the walk entered")
	assert.Equal(t, "2 archives", prog.Stage(), "and says so once the walk is done")

	// one.zip sorts before two.zip, and the resolver walks the scan directory in lexical order
	assert.Equal(t, []string{"", "1 archives (/one.zip)"}, stageAtEntry,
		"the row must take its stage back from the sub-pipeline once an archive is done")
}

func Test_archiveCataloger_reportsPeakUsageAndTheSlowestArchive(t *testing.T) {
	// self time excludes nested archives, or the outer archive would be named every scan
	innerJar := testutils.Zip(t, map[string][]byte{"README.txt": []byte("inner")})
	outerZip := testutils.Zip(t, map[string][]byte{"lib/inner.jar": innerJar})

	rootDir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(rootDir, "outer.zip"), outerZip, 0o600))

	const innerWork = 40 * time.Millisecond
	slow := NewTask("slow-inside-the-inner-archive", func(ctx context.Context, _ file.Resolver, _ sbomsync.Builder) error {
		if trav := archive.TraversalFromContext(ctx); trav != nil && strings.HasSuffix(archive.VirtualPath(trav.Location), "inner.jar") {
			time.Sleep(innerWork)
		}
		return nil
	})

	limiter := archive.NewLimiter(archive.Limits{MaxMemoryBytes: -1, MaxDiskBytes: -1})
	c := newTestCataloger(3, limiter, slow)
	require.NoError(t, c.catalog(context.Background(), dirTestResolver{dir: rootDir}, 0, sbomsync.NewBuilder(newTestSBOM())))

	assert.Equal(t, "/outer.zip!/lib/inner.jar", c.slowestPath, "the slowest archive is named by its full chain")
	assert.GreaterOrEqual(t, c.slowest, innerWork)
	assert.Equal(t, int64(2), c.progress.Current())

	// the peaks outlive the walk that set them
	peakMemory, _ := limiter.Peak()
	assert.Positive(t, peakMemory, "entries held in memory must show on the peak")
	memory, disk := limiter.InUse()
	assert.Zero(t, memory)
	assert.Zero(t, disk)
}

func Test_archiveCataloger_slowestIsUnsetWhenNoArchiveIsCataloged(t *testing.T) {
	rootDir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(rootDir, "notes.txt"), []byte("not an archive"), 0o600))

	noop := NewTask("noop", func(context.Context, file.Resolver, sbomsync.Builder) error { return nil })
	c := newTestCataloger(2, archive.NewLimiter(archive.Limits{MaxMemoryBytes: -1, MaxDiskBytes: -1}), noop)
	require.NoError(t, c.catalog(context.Background(), dirTestResolver{dir: rootDir}, 0, sbomsync.NewBuilder(newTestSBOM())))

	assert.Empty(t, c.slowestPath)
	assert.Zero(t, c.progress.Current())
	c.logStats() // must not panic with nothing to report
}

func Test_archiveCataloger_aMisnamedNonArchiveIsNotAnError(t *testing.T) {
	// the name says archive, the content does not: it is never opened
	rootDir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(rootDir, "notes.zip"),
		[]byte("this is prose, not an archive, whatever the extension claims\n"), 0o600))

	var ran int
	tsk := newTestTask(t, cataloging.DefaultArchiveSearchConfig().WithMaxDepth(1), countingTask(&ran))

	err := tsk.Execute(context.Background(), dirTestResolver{dir: rootDir}, sbomsync.NewBuilder(newTestSBOM()))

	assert.NoError(t, err, "a file that is not an archive is not a failure to report")
	assert.Zero(t, ran, "and nothing is cataloged inside it")
}

func Test_archiveCataloger_catalogsAZipBehindALauncherScript(t *testing.T) {
	// the Spring Boot executable jar shape: content sniffing types it as a shell script, so it reaches
	// the walk only by name and qualifies only by its end-of-central-directory record
	inner := testutils.Zip(t, map[string][]byte{"nested/marker.txt": []byte("found me")})
	prefixed := append([]byte("#!/bin/bash\nexec java -jar \"$0\" \"$@\"\nexit 0\n"),
		testutils.Zip(t, map[string][]byte{"BOOT-INF/lib/inner.jar": inner})...)

	rootDir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(rootDir, "app.jar"), prefixed, 0o600))

	var seen []string
	tsk := newTestTask(t, cataloging.DefaultArchiveSearchConfig().WithMaxDepth(3), capturingTask(t, &seen, nil))
	require.NoError(t, tsk.Execute(context.Background(), dirTestResolver{dir: rootDir}, sbomsync.NewBuilder(newTestSBOM())))

	assert.Equal(t, []string{"/app.jar", "/app.jar:BOOT-INF/lib/inner.jar"}, seen,
		"the stub must not hide the archive, and the walk must carry on into what it holds")
}

func Test_archiveCataloger_catalogsAZipBehindALargeExecutableStub(t *testing.T) {
	// Bazel-style self-extracting executable: an ELF stub well beyond the 64 KiB head scan window
	// followed by an appended zip.
	stub := append([]byte("\x7fELF"), make([]byte, 128*1024)...)
	payload := testutils.Zip(t, map[string][]byte{"nested/marker.txt": []byte("found me")})
	sfx := append(append([]byte(nil), stub...), payload...)

	t.Run("named like a zip or exe in a directory scan", func(t *testing.T) {
		rootDir := t.TempDir()
		require.NoError(t, os.WriteFile(filepath.Join(rootDir, "bazel.zip"), sfx, 0o600))
		require.NoError(t, os.WriteFile(filepath.Join(rootDir, "bazel.exe"), sfx, 0o600))

		var seen []string
		fileCounts := map[string]int{}
		tsk := newTestTask(t, cataloging.DefaultArchiveSearchConfig().WithMaxDepth(1), capturingTask(t, &seen, &fileCounts))
		require.NoError(t, tsk.Execute(context.Background(), dirTestResolver{dir: rootDir}, sbomsync.NewBuilder(newTestSBOM())))

		assert.ElementsMatch(t, []string{"/bazel.exe", "/bazel.zip"}, seen)
		assert.Equal(t, 1, fileCounts["/bazel.exe"])
		assert.Equal(t, 1, fileCounts["/bazel.zip"])
	})

	t.Run("extensionless binary with WithIncludeRootFiles", func(t *testing.T) {
		rootDir := t.TempDir()
		require.NoError(t, os.WriteFile(filepath.Join(rootDir, "bazel-9.3.1-linux-x86_64"), sfx, 0o600))

		var seen []string
		fileCounts := map[string]int{}
		tsk := NewArchiveCatalogerTask(
			cataloging.DefaultArchiveSearchConfig().WithMaxDepth(1),
			cataloging.UnknownsConfig{},
			[]Task{capturingTask(t, &seen, &fileCounts)},
			nil,
			nil,
			WithIncludeRootFiles(),
		)
		require.NotNil(t, tsk)

		s := newTestSBOM()
		require.NoError(t, tsk.Execute(context.Background(), dirTestResolver{dir: rootDir}, sbomsync.NewBuilder(s)))

		assert.Equal(t, []string{"/bazel-9.3.1-linux-x86_64"}, seen)
		assert.Equal(t, 1, fileCounts["/bazel-9.3.1-linux-x86_64"])
		assert.Empty(t, s.Artifacts.Unknowns)
	})

	t.Run("non-archive binary with stray EOCD bytes is skipped silently", func(t *testing.T) {
		rootDir := t.TempDir()
		notZip := append(append([]byte(nil), stub...), 'P', 'K', 0x05, 0x06)
		notZip = append(notZip, bytes.Repeat([]byte{0x41}, 64)...)
		require.NoError(t, os.WriteFile(filepath.Join(rootDir, "plain-tool"), notZip, 0o600))

		var ran int
		tsk := NewArchiveCatalogerTask(
			cataloging.DefaultArchiveSearchConfig().WithMaxDepth(1),
			cataloging.UnknownsConfig{},
			[]Task{countingTask(&ran)},
			nil,
			nil,
			WithIncludeRootFiles(),
		)
		require.NotNil(t, tsk)

		s := newTestSBOM()
		require.NoError(t, tsk.Execute(context.Background(), dirTestResolver{dir: rootDir}, sbomsync.NewBuilder(s)))

		assert.Zero(t, ran)
		assert.Empty(t, s.Artifacts.Unknowns)
	})

	t.Run("non-sniffed corrupt zip candidate is skipped silently", func(t *testing.T) {
		corrupt := append([]byte(nil), sfx...)
		cdIdx := bytes.LastIndex(corrupt, []byte{'P', 'K', 0x01, 0x02})
		require.Greater(t, cdIdx, 0)
		corrupt[cdIdx+28] = 0xff
		corrupt[cdIdx+29] = 0xff

		rootDir := t.TempDir()
		require.NoError(t, os.WriteFile(filepath.Join(rootDir, "corrupt-sfx"), corrupt, 0o600))

		var ran int
		tsk := NewArchiveCatalogerTask(
			cataloging.DefaultArchiveSearchConfig().WithMaxDepth(1),
			cataloging.UnknownsConfig{},
			[]Task{countingTask(&ran)},
			nil,
			nil,
			WithIncludeRootFiles(),
		)
		require.NotNil(t, tsk)

		s := newTestSBOM()
		require.NoError(t, tsk.Execute(context.Background(), dirTestResolver{dir: rootDir}, sbomsync.NewBuilder(s)))

		assert.Zero(t, ran)
		assert.Empty(t, s.Artifacts.Unknowns)
	})

	t.Run("WithIncludeRootFiles does not probe files inside subdirectories", func(t *testing.T) {
		rootDir := t.TempDir()
		subDir := filepath.Join(rootDir, "sub")
		require.NoError(t, os.MkdirAll(subDir, 0o755))
		require.NoError(t, os.WriteFile(filepath.Join(subDir, "nested-sfx"), sfx, 0o600))

		var seen []string
		fileCounts := map[string]int{}
		tsk := NewArchiveCatalogerTask(
			cataloging.DefaultArchiveSearchConfig().WithMaxDepth(1),
			cataloging.UnknownsConfig{},
			[]Task{capturingTask(t, &seen, &fileCounts)},
			nil,
			nil,
			WithIncludeRootFiles(),
		)
		require.NotNil(t, tsk)

		s := newTestSBOM()
		require.NoError(t, tsk.Execute(context.Background(), dirTestResolver{dir: rootDir}, sbomsync.NewBuilder(s)))

		assert.Empty(t, seen)
		assert.Empty(t, s.Artifacts.Unknowns)
	})

	t.Run("budget exhaustion during acquire records an unknown for non-sniffed candidates", func(t *testing.T) {
		origFloor := archiveTreeFloorBytes
		origRatio := archiveTreeRatio
		archiveTreeFloorBytes = 32
		archiveTreeRatio = 0
		t.Cleanup(func() {
			archiveTreeFloorBytes = origFloor
			archiveTreeRatio = origRatio
		})

		launcher := append([]byte("#!/bin/bash\n"), payload...)
		rootDir := t.TempDir()
		require.NoError(t, os.WriteFile(filepath.Join(rootDir, "app.jar"), launcher, 0o600))

		var ran int
		tsk := newTestTask(t, cataloging.DefaultArchiveSearchConfig().WithMaxDepth(1), countingTask(&ran))
		s := newTestSBOM()
		require.NoError(t, tsk.Execute(context.Background(), streamingDirResolver{dirTestResolver: dirTestResolver{dir: rootDir}}, sbomsync.NewBuilder(s)))

		assert.Zero(t, ran)
		reasons := s.Artifacts.Unknowns[file.NewCoordinates("/app.jar", "")]
		require.NotEmpty(t, reasons)
		assert.Contains(t, reasons[0], "decompression budget")
	})

	t.Run("WithNestedZipExtensions restricts depth > 0, normalizes case, and reports filtered archives when unknowns enabled", func(t *testing.T) {
		outerZip := testutils.Zip(t, map[string][]byte{
			"inner.jar":     testutils.Jar(t, "inner-lib", "1.0.0", nil),
			"nested.tar.gz": testutils.TarGz(t, map[string]string{"inside.txt": "skip me"}),
		})
		outerSFX := append(append([]byte(nil), stub...), outerZip...)
		rootDir := t.TempDir()
		require.NoError(t, os.WriteFile(filepath.Join(rootDir, "tool-sfx"), outerSFX, 0o600))

		var seen []string
		fileCounts := map[string]int{}
		tsk := NewArchiveCatalogerTask(
			cataloging.DefaultArchiveSearchConfig().WithMaxDepth(2),
			cataloging.UnknownsConfig{IncludeUnexpandedArchives: true},
			[]Task{capturingTask(t, &seen, &fileCounts)},
			nil,
			nil,
			WithIncludeRootFiles(),
			WithNestedZipExtensions(map[string]struct{}{".JAR": {}}),
		)
		require.NotNil(t, tsk)

		s := newTestSBOM()
		require.NoError(t, tsk.Execute(context.Background(), dirTestResolver{dir: rootDir}, sbomsync.NewBuilder(s)))

		assert.Equal(t, []string{"/tool-sfx", "/tool-sfx:inner.jar"}, seen)
		tarCoords := file.Coordinates{RealPath: "/tool-sfx", FullPath: "/tool-sfx!/nested.tar.gz"}
		require.NotEmpty(t, s.Artifacts.Unknowns[tarCoords])
		assert.Contains(t, s.Artifacts.Unknowns[tarCoords][0], "nested archive not cataloged")
	})

	t.Run("WithNestedZipExtensions refuses disguised tar.gz and symlinked tar.gz with .jar extension", func(t *testing.T) {
		nestedTar := testutils.TarGz(t, map[string]string{"inside.txt": "skip me"})
		var outerBuf bytes.Buffer
		zw := zip.NewWriter(&outerBuf)
		for name, content := range map[string][]byte{
			"disguised.jar":  nestedTar,
			"payload.tar.gz": nestedTar,
		} {
			w, err := zw.Create(name)
			require.NoError(t, err)
			_, err = w.Write(content)
			require.NoError(t, err)
		}
		linkHdr := &zip.FileHeader{Name: "link.jar", Method: zip.Store}
		linkHdr.SetMode(os.ModeSymlink | 0o777)
		lw, err := zw.CreateHeader(linkHdr)
		require.NoError(t, err)
		_, err = lw.Write([]byte("payload.tar.gz"))
		require.NoError(t, err)
		require.NoError(t, zw.Close())

		outerSFX := append(append([]byte(nil), stub...), outerBuf.Bytes()...)
		rootDir := t.TempDir()
		require.NoError(t, os.WriteFile(filepath.Join(rootDir, "tool-sfx"), outerSFX, 0o600))

		for _, includeUnknowns := range []bool{false, true} {
			var seen []string
			fileCounts := map[string]int{}
			tsk := NewArchiveCatalogerTask(
				cataloging.DefaultArchiveSearchConfig().WithMaxDepth(2),
				cataloging.UnknownsConfig{IncludeUnexpandedArchives: includeUnknowns},
				[]Task{capturingTask(t, &seen, &fileCounts)},
				nil,
				nil,
				WithIncludeRootFiles(),
				WithNestedZipExtensions(map[string]struct{}{".jar": {}}),
			)
			require.NotNil(t, tsk)

			s := newTestSBOM()
			require.NoError(t, tsk.Execute(context.Background(), dirTestResolver{dir: rootDir}, sbomsync.NewBuilder(s)))

			assert.Equal(t, []string{"/tool-sfx"}, seen, "neither disguised.jar nor link.jar -> payload.tar.gz may be expanded")
			if includeUnknowns {
				disguisedCoords := file.Coordinates{RealPath: "/tool-sfx", FullPath: "/tool-sfx!/disguised.jar"}
				payloadCoords := file.Coordinates{RealPath: "/tool-sfx", FullPath: "/tool-sfx!/payload.tar.gz"}
				require.NotEmpty(t, s.Artifacts.Unknowns[disguisedCoords])
				assert.Contains(t, s.Artifacts.Unknowns[disguisedCoords][0], "nested archive cataloging is disabled")
				require.NotEmpty(t, s.Artifacts.Unknowns[payloadCoords])
				assert.Contains(t, s.Artifacts.Unknowns[payloadCoords][0], "nested archive cataloging is disabled")
			} else {
				assert.Empty(t, s.Artifacts.Unknowns)
			}
		}
	})

	t.Run("WithNestedZipExtensions applies extension and unknowns filtering at depth == maxDepth boundary", func(t *testing.T) {
		innerJar := testutils.Jar(t, "inner-lib", "1.0.0", map[string][]byte{
			"deep.tar.gz": testutils.TarGz(t, map[string]string{"inside.txt": "skip me"}),
			"deep.jar":    testutils.Jar(t, "deep-lib", "2.0.0", nil),
		})
		outerZip := testutils.Zip(t, map[string][]byte{"inner.jar": innerJar})
		outerSFX := append(append([]byte(nil), stub...), outerZip...)
		rootDir := t.TempDir()
		require.NoError(t, os.WriteFile(filepath.Join(rootDir, "tool-sfx"), outerSFX, 0o600))

		tarCoords := file.Coordinates{RealPath: "/tool-sfx", FullPath: "/tool-sfx!/inner.jar!/deep.tar.gz"}
		jarCoords := file.Coordinates{RealPath: "/tool-sfx", FullPath: "/tool-sfx!/inner.jar!/deep.jar"}

		for _, includeUnknowns := range []bool{false, true} {
			var seen []string
			fileCounts := map[string]int{}
			tsk := NewArchiveCatalogerTask(
				cataloging.DefaultArchiveSearchConfig().WithMaxDepth(2),
				cataloging.UnknownsConfig{IncludeUnexpandedArchives: includeUnknowns},
				[]Task{capturingTask(t, &seen, &fileCounts)},
				nil,
				nil,
				WithIncludeRootFiles(),
				WithNestedZipExtensions(map[string]struct{}{".jar": {}}),
			)
			require.NotNil(t, tsk)

			s := newTestSBOM()
			require.NoError(t, tsk.Execute(context.Background(), dirTestResolver{dir: rootDir}, sbomsync.NewBuilder(s)))

			assert.Equal(t, []string{"/tool-sfx", "/tool-sfx:inner.jar"}, seen)
			require.NotEmpty(t, s.Artifacts.Unknowns[jarCoords])
			assert.Contains(t, s.Artifacts.Unknowns[jarCoords][0], "depth limit was reached")
			if includeUnknowns {
				require.NotEmpty(t, s.Artifacts.Unknowns[tarCoords])
				assert.Contains(t, s.Artifacts.Unknowns[tarCoords][0], "nested archive cataloging is disabled")
			} else {
				assert.Empty(t, s.Artifacts.Unknowns[tarCoords])
			}
		}
	})

	t.Run("WithNestedZipExtensions with empty allowlist fails closed at depth > 0", func(t *testing.T) {
		outerZip := testutils.Zip(t, map[string][]byte{
			"inner.jar":     testutils.Jar(t, "inner-lib", "1.0.0", nil),
			"nested.tar.gz": testutils.TarGz(t, map[string]string{"inside.txt": "skip me"}),
		})
		outerSFX := append(append([]byte(nil), stub...), outerZip...)
		rootDir := t.TempDir()
		require.NoError(t, os.WriteFile(filepath.Join(rootDir, "tool-sfx"), outerSFX, 0o600))

		var seen []string
		fileCounts := map[string]int{}
		tsk := NewArchiveCatalogerTask(
			cataloging.DefaultArchiveSearchConfig().WithMaxDepth(2),
			cataloging.UnknownsConfig{},
			[]Task{capturingTask(t, &seen, &fileCounts)},
			nil,
			nil,
			WithIncludeRootFiles(),
			WithNestedZipExtensions(map[string]struct{}{}),
		)
		require.NotNil(t, tsk)

		s := newTestSBOM()
		require.NoError(t, tsk.Execute(context.Background(), dirTestResolver{dir: rootDir}, sbomsync.NewBuilder(s)))

		assert.Equal(t, []string{"/tool-sfx"}, seen)
	})

	t.Run("WithNestedZipExtensions enforces zip-only at depth 0 and allows nested Java .rar zips", func(t *testing.T) {
		// Depth 0: a tar.gz and a PK\x03\x04-prefixed USTAR tar must both be refused when zip-only is set.
		var pkTar bytes.Buffer
		tw := tar.NewWriter(&pkTar)
		require.NoError(t, tw.WriteHeader(&tar.Header{Name: "PK\x03\x04entry.txt", Mode: 0o644, Size: 2, Typeflag: tar.TypeReg}))
		_, err := tw.Write([]byte("hi"))
		require.NoError(t, err)
		require.NoError(t, tw.Close())

		for name, body := range map[string][]byte{
			"swapped.tar.gz": testutils.TarGz(t, map[string]string{"inside.txt": "nope"}),
			"polyglot.tar":   pkTar.Bytes(),
		} {
			rootDir := t.TempDir()
			require.NoError(t, os.WriteFile(filepath.Join(rootDir, name), body, 0o600))

			var seen []string
			fileCounts := map[string]int{}
			tsk := NewArchiveCatalogerTask(
				cataloging.DefaultArchiveSearchConfig().WithMaxDepth(2),
				cataloging.UnknownsConfig{},
				[]Task{capturingTask(t, &seen, &fileCounts)},
				nil,
				nil,
				WithIncludeRootFiles(),
				WithNestedZipExtensions(map[string]struct{}{".jar": {}, ".rar": {}}),
			)
			require.NotNil(t, tsk)

			s := newTestSBOM()
			require.NoError(t, tsk.Execute(context.Background(), dirTestResolver{dir: rootDir}, sbomsync.NewBuilder(s)))
			assert.Empty(t, seen, "non-zip root %s must not be extracted", name)
		}

		// Depth 1: a nested Java Resource Adapter (.rar zip) and .gz-named zip must be cataloged deterministically.
		outerZip := testutils.Zip(t, map[string][]byte{
			"adapter.rar": testutils.Jar(t, "ra-lib", "1.0.0", nil),
			"app.gz.jar":  testutils.Jar(t, "gz-named-lib", "1.0.0", nil),
		})
		outerSFX := append(append([]byte(nil), stub...), outerZip...)
		rootDir := t.TempDir()
		require.NoError(t, os.WriteFile(filepath.Join(rootDir, "tool-sfx"), outerSFX, 0o600))

		var seen []string
		fileCounts := map[string]int{}
		tsk := NewArchiveCatalogerTask(
			cataloging.DefaultArchiveSearchConfig().WithMaxDepth(2),
			cataloging.UnknownsConfig{},
			[]Task{capturingTask(t, &seen, &fileCounts)},
			nil,
			nil,
			WithIncludeRootFiles(),
			WithNestedZipExtensions(map[string]struct{}{".jar": {}, ".rar": {}}),
		)
		require.NotNil(t, tsk)

		s := newTestSBOM()
		require.NoError(t, tsk.Execute(context.Background(), dirTestResolver{dir: rootDir}, sbomsync.NewBuilder(s)))
		assert.ElementsMatch(t, []string{"/tool-sfx", "/tool-sfx:adapter.rar", "/tool-sfx:app.gz.jar"}, seen)
	})

	t.Run("corrupt non-sniffed SFX failing zip header parsing is skipped silently", func(t *testing.T) {
		twoEntryZip := testutils.Zip(t, map[string][]byte{
			"a.txt": []byte("alpha"),
			"b.txt": []byte("beta"),
		})
		firstCD := bytes.Index(twoEntryZip, []byte{'P', 'K', 0x01, 0x02})
		require.Greater(t, firstCD, 0)
		secondCD := bytes.Index(twoEntryZip[firstCD+4:], []byte{'P', 'K', 0x01, 0x02})
		require.Greater(t, secondCD, 0)
		corruptZip := append([]byte(nil), twoEntryZip...)
		corruptZip[firstCD+4+secondCD] = 0x00

		corruptSFX := append(append([]byte(nil), stub...), corruptZip...)
		rootDir := t.TempDir()
		require.NoError(t, os.WriteFile(filepath.Join(rootDir, "corrupt-sfx"), corruptSFX, 0o600))

		var seen []string
		fileCounts := map[string]int{}
		tsk := NewArchiveCatalogerTask(
			cataloging.DefaultArchiveSearchConfig().WithMaxDepth(1),
			cataloging.UnknownsConfig{},
			[]Task{capturingTask(t, &seen, &fileCounts)},
			nil,
			nil,
			WithIncludeRootFiles(),
		)
		require.NotNil(t, tsk)

		s := newTestSBOM()
		require.NoError(t, tsk.Execute(context.Background(), dirTestResolver{dir: rootDir}, sbomsync.NewBuilder(s)))

		assert.Empty(t, seen)
		assert.Empty(t, s.Artifacts.Unknowns)
	})
}

func (d dirTestResolver) FilesByMIMEType(types ...string) ([]file.Location, error) {
	return filesByMIMEType(d.dir, d.fsid, types...)
}

func filesByMIMEType(dir, fsid string, types ...string) ([]file.Location, error) {
	wanted := strset.New(types...)
	var locs []file.Location
	err := filepath.WalkDir(dir, func(path string, entry fs.DirEntry, err error) error {
		if err != nil || entry.IsDir() {
			return err
		}
		f, err := os.Open(path)
		if err != nil {
			return err
		}
		mimeType := stereoscopeFile.MIMEType(f)
		if closeErr := f.Close(); closeErr != nil {
			return closeErr
		}
		if !wanted.Has(mimeType) {
			return nil
		}
		rel, err := filepath.Rel(dir, path)
		if err != nil {
			return err
		}
		coords := file.Coordinates{RealPath: "/" + filepath.ToSlash(rel), FileSystemID: fsid}
		locs = append(locs, file.NewLocationFromCoordinates(coords))
		return nil
	})
	return locs, err
}

func (d dirTestResolver) FileContentsByLocation(loc file.Location) (io.ReadCloser, error) {
	return os.Open(filepath.Join(d.dir, filepath.FromSlash(loc.RealPath)))
}

func (d dirTestResolver) FileMetadataByLocation(loc file.Location) (file.Metadata, error) {
	info, err := os.Stat(filepath.Join(d.dir, filepath.FromSlash(loc.RealPath)))
	return file.Metadata{FileInfo: info}, err
}

// matchesAnyGlob matches the resolver-relative path with a leading slash, the form a real resolver
// globs over. No patterns matches everything.
func matchesAnyGlob(root, path string, patterns []string) bool {
	if len(patterns) == 0 {
		return true
	}
	rel, err := filepath.Rel(root, path)
	if err != nil {
		return false
	}
	rel = "/" + filepath.ToSlash(rel)
	for _, pattern := range patterns {
		if ok, err := doublestar.Match(pattern, rel); err == nil && ok {
			return true
		}
	}
	return false
}

func (r twoLayerResolver) FilesByGlob(_ ...string) ([]file.Location, error) {
	return nil, nil
}

func (d dirTestResolver) FilesByGlob(patterns ...string) ([]file.Location, error) {
	var locs []file.Location
	err := filepath.WalkDir(d.dir, func(path string, entry fs.DirEntry, err error) error {
		if err != nil || entry.IsDir() {
			return err
		}
		if !matchesAnyGlob(d.dir, path, patterns) {
			return nil
		}
		rel, err := filepath.Rel(d.dir, path)
		if err != nil {
			return err
		}
		coords := file.Coordinates{RealPath: "/" + filepath.ToSlash(rel), FileSystemID: d.fsid}
		locs = append(locs, file.NewLocationFromCoordinates(coords))
		return nil
	})
	return locs, err
}

func (r twoLayerResolver) FilesByMIMEType(_ ...string) ([]file.Location, error) {
	var locs []file.Location
	for _, fsid := range []string{"layer-one", "layer-two"} {
		locs = append(locs, file.NewLocationFromCoordinates(file.NewCoordinates(r.path, fsid)))
	}
	return locs, nil
}

func (r twoLayerResolver) FileContentsByLocation(loc file.Location) (io.ReadCloser, error) {
	body, ok := r.contentBy[loc.FileSystemID]
	if !ok {
		return nil, os.ErrNotExist
	}
	return io.NopCloser(bytes.NewReader(body)), nil
}

// FileMetadataByLocation reports no metadata, so the archive falls back to the minimum budget.
func (r twoLayerResolver) FileMetadataByLocation(file.Location) (file.Metadata, error) {
	return file.Metadata{}, os.ErrNotExist
}

// incompressible returns n bytes deflate cannot shrink, so an archive built from them has a
// predictable size to set a limit against.
func incompressible(n int) []byte {
	b := make([]byte, n)
	x := uint32(12345)
	for i := range b {
		x = x*1664525 + 1013904223
		b[i] = byte(x >> 24)
	}
	return b
}

func (p *recordingPublisher) Publish(e partybus.Event) {
	p.events = append(p.events, e)
}
