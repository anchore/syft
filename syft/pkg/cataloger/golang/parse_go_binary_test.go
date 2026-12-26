package golang

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime/debug"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/anchore/syft/internal/testutils"
	"github.com/anchore/syft/syft/cataloging"
	"github.com/anchore/syft/syft/file"
	"github.com/anchore/syft/syft/internal/fileresolver"
	"github.com/anchore/syft/syft/internal/unionreader"
	"github.com/anchore/syft/syft/pkg"
	"github.com/anchore/syft/syft/pkg/cataloger/internal/pkgtest"
)

// make will run the default make target for the given test fixture path
func runMakeTarget(t *testing.T, fixtureName string) {
	// the fixture binaries are built inside linux containers
	testutils.SkipWithoutLinuxContainers(t)
	cwd, err := os.Getwd()
	require.NoError(t, err)
	fixtureDir := filepath.Join(cwd, "testdata/", fixtureName)

	t.Logf("Generating Fixture in %q", fixtureDir)

	cmd := exec.Command("make")
	cmd.Dir = fixtureDir

	stderr, err := cmd.StderrPipe()
	require.NoError(t, err)

	stdout, err := cmd.StdoutPipe()
	require.NoError(t, err)

	err = cmd.Start()
	require.NoError(t, err)

	show := func(label string, reader io.ReadCloser) {
		scanner := bufio.NewScanner(reader)
		scanner.Split(bufio.ScanLines)
		for scanner.Scan() {
			t.Logf("%s: %s", label, scanner.Text())
		}
	}
	go show("out", stdout)
	go show("err", stderr)

	if err := cmd.Wait(); err != nil {
		if exiterr, ok := err.(*exec.ExitError); ok {
			// The program has exited with an exit code != 0

			// This works on both Unix and Windows. Although package
			// syscall is generally platform dependent, WaitStatus is
			// defined for both Unix and Windows and in both cases has
			// an ExitStatus() method with the same signature.
			if status, ok := exiterr.Sys().(syscall.WaitStatus); ok {
				if status.ExitStatus() != 0 {
					t.Fatalf("failed to generate fixture: rc=%d", status.ExitStatus())
				}
			}
		} else {
			t.Fatalf("unable to get generate fixture result: %+v", err)
		}
	}
}

func Test_getGOARCHFromBin(t *testing.T) {
	runMakeTarget(t, "archs")

	tests := []struct {
		name     string
		filepath string
		expected string
	}{
		{
			name:     "pe",
			filepath: "testdata/archs/binaries/hello-win-amd64",
			// see: https://docs.microsoft.com/en-us/windows/win32/debug/pe-format#machine-types
			expected: strconv.Itoa(0x8664),
		},
		{
			name:     "elf-ppc64",
			filepath: "testdata/archs/binaries/hello-linux-ppc64le",
			expected: "ppc64",
		},
		{
			name:     "mach-o-arm64",
			filepath: "testdata/archs/binaries/hello-mach-o-arm64",
			expected: "arm64",
		},
		{
			name:     "linux-arm",
			filepath: "testdata/archs/binaries/hello-linux-arm",
			expected: "arm",
		},
		{
			name:     "xcoff-32bit",
			filepath: "testdata/xcoff/gcc-ppc32-aix-dwarf2-exec",
			expected: strconv.Itoa(0x1DF),
		},
		{
			name:     "xcoff-64bit",
			filepath: "testdata/xcoff/gcc-ppc64-aix-dwarf2-exec",
			expected: strconv.Itoa(0x1F7),
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f, err := os.Open(tt.filepath)
			require.NoError(t, err)
			t.Cleanup(func() { _ = f.Close() })

			arch, err := getGOARCHFromBin(f)
			require.NoError(t, err)
			assert.Equal(t, tt.expected, arch)
		})
	}
}

func TestBuildGoPkgInfo(t *testing.T) {
	const (
		goCompiledVersion = "1.18"
		archDetails       = "amd64"
	)

	defaultBuildSettings := []pkg.KeyValue{
		{
			Key:   "GOARCH",
			Value: "amd64",
		},
		{
			Key:   "GOOS",
			Value: "darwin",
		},
		{
			Key:   "GOAMD64",
			Value: "v1",
		},
	}

	unmodifiedMain := pkg.Package{
		Name:     "github.com/anchore/syft",
		Language: pkg.Go,
		Type:     pkg.GoModulePkg,
		Version:  "", // this was (devel) but we cleared it explicitly
		PURL:     "pkg:golang/github.com/anchore/syft",
		Locations: file.NewLocationSet(
			file.NewLocationFromCoordinates(
				file.NewCoordinates("/a-path", "layer-id"),
			).WithAnnotation(pkg.EvidenceAnnotationKey, pkg.PrimaryEvidenceAnnotation),
		),
		Metadata: pkg.GolangBinaryBuildinfoEntry{
			GoCompiledVersion: goCompiledVersion,
			Architecture:      archDetails,
			BuildSettings:     defaultBuildSettings,
			MainModule:        "github.com/anchore/syft",
		},
	}

	tests := []struct {
		name          string
		mod           *extendedBuildInfo
		expected      []pkg.Package
		cfg           *CatalogerConfig
		binaryContent string
	}{
		{
			name: "package without name",
			mod: &extendedBuildInfo{
				BuildInfo: &debug.BuildInfo{
					Deps: []*debug.Module{
						{
							Path: "github.com/adrg/xdg",
						},
						{
							Path:    "",
							Version: "v0.2.1",
						},
					},
				},
				cryptoSettings: nil,
				arch:           "",
			},
			expected: []pkg.Package{
				{
					Name:     "github.com/adrg/xdg",
					PURL:     "pkg:golang/github.com/adrg/xdg",
					Language: pkg.Go,
					Type:     pkg.GoModulePkg,
					Locations: file.NewLocationSet(
						file.NewLocationFromCoordinates(
							file.NewCoordinates("/a-path", "layer-id"),
						).WithAnnotation(pkg.EvidenceAnnotationKey, pkg.PrimaryEvidenceAnnotation),
					),
					Metadata: pkg.GolangBinaryBuildinfoEntry{},
				},
			},
		},
		{
			name:     "buildGoPkgInfo parses a blank mod and returns no packages",
			mod:      &extendedBuildInfo{BuildInfo: &debug.BuildInfo{}, cryptoSettings: nil, arch: ""},
			expected: []pkg.Package(nil),
		},
		{
			name: "parse a mod without main module",
			mod: &extendedBuildInfo{
				BuildInfo: &debug.BuildInfo{
					GoVersion: goCompiledVersion,
					Settings: []debug.BuildSetting{
						{Key: "GOARCH", Value: archDetails},
						{Key: "GOOS", Value: "darwin"},
						{Key: "GOAMD64", Value: "v1"},
					},
					Deps: []*debug.Module{
						{
							Path:    "github.com/adrg/xdg",
							Version: "v0.2.1",
							Sum:     "h1:VSVdnH7cQ7V+B33qSJHTCRlNgra1607Q8PzEmnvb2Ic=",
						},
					},
				},
				cryptoSettings: nil,
				arch:           archDetails,
			},
			expected: []pkg.Package{
				{
					Name:     "github.com/adrg/xdg",
					Version:  "v0.2.1",
					PURL:     "pkg:golang/github.com/adrg/xdg@v0.2.1",
					Language: pkg.Go,
					Type:     pkg.GoModulePkg,
					Locations: file.NewLocationSet(
						file.NewLocationFromCoordinates(
							file.NewCoordinates("/a-path", "layer-id"),
						).WithAnnotation(pkg.EvidenceAnnotationKey, pkg.PrimaryEvidenceAnnotation),
					),
					Metadata: pkg.GolangBinaryBuildinfoEntry{
						GoCompiledVersion: goCompiledVersion,
						Architecture:      archDetails,
						H1Digest:          "h1:VSVdnH7cQ7V+B33qSJHTCRlNgra1607Q8PzEmnvb2Ic=",
					},
				},
			},
		},
		{
			name: "parse a mod with path but no main module",
			mod: &extendedBuildInfo{
				BuildInfo: &debug.BuildInfo{
					GoVersion: goCompiledVersion,
					Settings: []debug.BuildSetting{
						{Key: "GOARCH", Value: archDetails},
						{Key: "GOOS", Value: "darwin"},
						{Key: "GOAMD64", Value: "v1"},
					},
					Path: "github.com/a/b/c",
				},
				cryptoSettings: []string{"boringcrypto + fips"},
				arch:           archDetails,
			},
			expected: []pkg.Package{
				{
					Name:     "github.com/a/b/c",
					Version:  "", // this was (devel) but we cleared it explicitly
					PURL:     "pkg:golang/github.com/a/b/c",
					Language: pkg.Go,
					Type:     pkg.GoModulePkg,
					Locations: file.NewLocationSet(
						file.NewLocationFromCoordinates(
							file.NewCoordinates("/a-path", "layer-id"),
						).WithAnnotation(pkg.EvidenceAnnotationKey, pkg.PrimaryEvidenceAnnotation),
					),
					Metadata: pkg.GolangBinaryBuildinfoEntry{
						GoCompiledVersion: goCompiledVersion,
						Architecture:      archDetails,
						H1Digest:          "",
						BuildSettings: []pkg.KeyValue{
							{
								Key:   "GOARCH",
								Value: archDetails,
							},
							{
								Key:   "GOOS",
								Value: "darwin",
							},
							{
								Key:   "GOAMD64",
								Value: "v1",
							},
						},
						MainModule:       "github.com/a/b/c",
						GoCryptoSettings: []string{"boringcrypto + fips"},
					},
				},
			},
		},
		{
			name: "parse a mod without packages",
			mod: &extendedBuildInfo{
				BuildInfo: &debug.BuildInfo{
					GoVersion: goCompiledVersion,
					Main:      debug.Module{Path: "github.com/anchore/syft", Version: "(devel)"},
					Settings: []debug.BuildSetting{
						{Key: "GOARCH", Value: archDetails},
						{Key: "GOOS", Value: "darwin"},
						{Key: "GOAMD64", Value: "v1"},
					},
				},
				cryptoSettings: nil,
				arch:           archDetails,
			},
			expected: []pkg.Package{unmodifiedMain},
		},
		{
			name: "parse main mod and replace devel pseudo version and ldflags exists (but contains no version)",
			mod: &extendedBuildInfo{
				BuildInfo: &debug.BuildInfo{
					GoVersion: goCompiledVersion,
					Main:      debug.Module{Path: "github.com/anchore/syft", Version: "(devel)"},
					Settings: []debug.BuildSetting{
						{Key: "GOARCH", Value: archDetails},
						{Key: "GOOS", Value: "darwin"},
						{Key: "GOAMD64", Value: "v1"},
						{Key: "vcs.revision", Value: "41bc6bb410352845f22766e27dd48ba93aa825a4"},
						{Key: "vcs.time", Value: "2022-10-14T19:54:57Z"},
						{Key: "-ldflags", Value: `build	-ldflags="-w -s -extldflags '-static' -X blah=foobar`},
					},
				},
				cryptoSettings: nil,
				arch:           archDetails,
			},
			expected: []pkg.Package{
				{
					Name:     "github.com/anchore/syft",
					Language: pkg.Go,
					Type:     pkg.GoModulePkg,
					Version:  "v0.0.0-20221014195457-41bc6bb41035",
					PURL:     "pkg:golang/github.com/anchore/syft@v0.0.0-20221014195457-41bc6bb41035",
					Locations: file.NewLocationSet(
						file.NewLocationFromCoordinates(
							file.NewCoordinates("/a-path", "layer-id"),
						).WithAnnotation(pkg.EvidenceAnnotationKey, pkg.PrimaryEvidenceAnnotation),
					),
					Metadata: pkg.GolangBinaryBuildinfoEntry{
						GoCompiledVersion: goCompiledVersion,
						Architecture:      archDetails,
						BuildSettings: []pkg.KeyValue{
							{
								Key:   "GOARCH",
								Value: archDetails,
							},
							{
								Key:   "GOOS",
								Value: "darwin",
							},
							{
								Key:   "GOAMD64",
								Value: "v1",
							},
							{
								Key:   "vcs.revision",
								Value: "41bc6bb410352845f22766e27dd48ba93aa825a4",
							},
							{
								Key:   "vcs.time",
								Value: "2022-10-14T19:54:57Z",
							},
							{
								Key:   "-ldflags",
								Value: `build	-ldflags="-w -s -extldflags '-static' -X blah=foobar`,
							},
						},
						MainModule: "github.com/anchore/syft",
					},
				},
			},
		},
		{
			name: "parse main mod and replace devel version with one from ldflags with vcs. build settings",
			mod: &extendedBuildInfo{
				BuildInfo: &debug.BuildInfo{
					GoVersion: goCompiledVersion,
					Main:      debug.Module{Path: "github.com/anchore/syft", Version: "(devel)"},
					Settings: []debug.BuildSetting{
						{Key: "GOARCH", Value: archDetails},
						{Key: "GOOS", Value: "darwin"},
						{Key: "GOAMD64", Value: "v1"},
						{Key: "vcs.revision", Value: "41bc6bb410352845f22766e27dd48ba93aa825a4"},
						{Key: "vcs.time", Value: "2022-10-14T19:54:57Z"},
						{Key: "-ldflags", Value: `build	-ldflags="-w -s -extldflags '-static' -X github.com/anchore/syft/internal/version.version=0.79.0`},
					},
				},
				cryptoSettings: nil,
				arch:           archDetails,
			},
			expected: []pkg.Package{
				{
					Name:     "github.com/anchore/syft",
					Language: pkg.Go,
					Type:     pkg.GoModulePkg,
					Version:  "v0.79.0",
					PURL:     "pkg:golang/github.com/anchore/syft@v0.79.0",
					Locations: file.NewLocationSet(
						file.NewLocationFromCoordinates(
							file.NewCoordinates("/a-path", "layer-id"),
						).WithAnnotation(pkg.EvidenceAnnotationKey, pkg.PrimaryEvidenceAnnotation),
					),
					Metadata: pkg.GolangBinaryBuildinfoEntry{
						GoCompiledVersion: goCompiledVersion,
						Architecture:      archDetails,
						BuildSettings: []pkg.KeyValue{
							{
								Key:   "GOARCH",
								Value: archDetails,
							},
							{
								Key:   "GOOS",
								Value: "darwin",
							},
							{
								Key:   "GOAMD64",
								Value: "v1",
							},
							{
								Key:   "vcs.revision",
								Value: "41bc6bb410352845f22766e27dd48ba93aa825a4",
							},
							{
								Key:   "vcs.time",
								Value: "2022-10-14T19:54:57Z",
							},
							{
								Key:   "-ldflags",
								Value: `build	-ldflags="-w -s -extldflags '-static' -X github.com/anchore/syft/internal/version.version=0.79.0`,
							},
						},
						MainModule: "github.com/anchore/syft",
					},
				},
			},
		},
		{
			name: "parse main mod and replace devel version with one from ldflags without any vcs. build settings",
			mod: &extendedBuildInfo{
				BuildInfo: &debug.BuildInfo{
					GoVersion: goCompiledVersion,
					Main:      debug.Module{Path: "github.com/anchore/syft", Version: "(devel)"},
					Settings: []debug.BuildSetting{
						{Key: "GOARCH", Value: archDetails},
						{Key: "GOOS", Value: "darwin"},
						{Key: "GOAMD64", Value: "v1"},
						{Key: "-ldflags", Value: `build	-ldflags="-w -s -extldflags '-static' -X github.com/anchore/syft/internal/version.version=0.79.0`},
					},
				},
				cryptoSettings: nil,
				arch:           archDetails,
			},
			expected: []pkg.Package{
				{
					Name:     "github.com/anchore/syft",
					Language: pkg.Go,
					Type:     pkg.GoModulePkg,
					Version:  "v0.79.0",
					PURL:     "pkg:golang/github.com/anchore/syft@v0.79.0",
					Locations: file.NewLocationSet(
						file.NewLocationFromCoordinates(
							file.NewCoordinates("/a-path", "layer-id"),
						).WithAnnotation(pkg.EvidenceAnnotationKey, pkg.PrimaryEvidenceAnnotation),
					),
					Metadata: pkg.GolangBinaryBuildinfoEntry{
						GoCompiledVersion: goCompiledVersion,
						Architecture:      archDetails,
						BuildSettings: []pkg.KeyValue{
							{
								Key:   "GOARCH",
								Value: archDetails,
							},
							{
								Key:   "GOOS",
								Value: "darwin",
							},
							{
								Key:   "GOAMD64",
								Value: "v1",
							},
							{
								Key:   "-ldflags",
								Value: `build	-ldflags="-w -s -extldflags '-static' -X github.com/anchore/syft/internal/version.version=0.79.0`,
							},
						},
						MainModule: "github.com/anchore/syft",
					},
				},
			},
		},
		{
			name: "parse main mod and replace devel version with one from ldflags main.version without any vcs. build settings",
			mod: &extendedBuildInfo{
				BuildInfo: &debug.BuildInfo{
					GoVersion: goCompiledVersion,
					Main:      debug.Module{Path: "github.com/anchore/syft", Version: "(devel)"},
					Settings: []debug.BuildSetting{
						{Key: "GOARCH", Value: archDetails},
						{Key: "GOOS", Value: "darwin"},
						{Key: "GOAMD64", Value: "v1"},
						{Key: "-ldflags", Value: `build	-ldflags="-w -s -extldflags '-static' -X main.version=0.79.0`},
					},
				},
				cryptoSettings: nil,
				arch:           archDetails,
			},
			expected: []pkg.Package{
				{
					Name:     "github.com/anchore/syft",
					Language: pkg.Go,
					Type:     pkg.GoModulePkg,
					Version:  "v0.79.0",
					PURL:     "pkg:golang/github.com/anchore/syft@v0.79.0",
					Locations: file.NewLocationSet(
						file.NewLocationFromCoordinates(
							file.NewCoordinates("/a-path", "layer-id"),
						).WithAnnotation(pkg.EvidenceAnnotationKey, pkg.PrimaryEvidenceAnnotation),
					),
					Metadata: pkg.GolangBinaryBuildinfoEntry{
						GoCompiledVersion: goCompiledVersion,
						Architecture:      archDetails,
						BuildSettings: []pkg.KeyValue{
							{
								Key:   "GOARCH",
								Value: archDetails,
							},
							{
								Key:   "GOOS",
								Value: "darwin",
							},
							{
								Key:   "GOAMD64",
								Value: "v1",
							},
							{
								Key:   "-ldflags",
								Value: `build	-ldflags="-w -s -extldflags '-static' -X main.version=0.79.0`,
							},
						},
						MainModule: "github.com/anchore/syft",
					},
				},
			},
		},
		{
			name: "parse main mod and replace devel version with one from ldflags main.Version without any vcs. build settings",
			mod: &extendedBuildInfo{
				BuildInfo: &debug.BuildInfo{
					GoVersion: goCompiledVersion,
					Main:      debug.Module{Path: "github.com/anchore/syft", Version: "(devel)"},
					Settings: []debug.BuildSetting{
						{Key: "GOARCH", Value: archDetails},
						{Key: "GOOS", Value: "darwin"},
						{Key: "GOAMD64", Value: "v1"},
						{Key: "-ldflags", Value: `build	-ldflags="-w -s -extldflags '-static' -X main.Version=0.79.0`},
					},
				},
				cryptoSettings: nil,
				arch:           archDetails,
			},
			expected: []pkg.Package{
				{
					Name:     "github.com/anchore/syft",
					Language: pkg.Go,
					Type:     pkg.GoModulePkg,
					Version:  "v0.79.0",
					PURL:     "pkg:golang/github.com/anchore/syft@v0.79.0",
					Locations: file.NewLocationSet(
						file.NewLocationFromCoordinates(
							file.NewCoordinates("/a-path", "layer-id"),
						).WithAnnotation(pkg.EvidenceAnnotationKey, pkg.PrimaryEvidenceAnnotation),
					),
					Metadata: pkg.GolangBinaryBuildinfoEntry{
						GoCompiledVersion: goCompiledVersion,
						Architecture:      archDetails,
						BuildSettings: []pkg.KeyValue{
							{
								Key:   "GOARCH",
								Value: archDetails,
							},
							{
								Key:   "GOOS",
								Value: "darwin",
							},
							{
								Key:   "GOAMD64",
								Value: "v1",
							},
							{
								Key:   "-ldflags",
								Value: `build	-ldflags="-w -s -extldflags '-static' -X main.Version=0.79.0`,
							},
						},
						MainModule: "github.com/anchore/syft",
					},
				},
			},
		},
		{
			name: "parse main mod and replace devel version with a pseudo version",
			mod: &extendedBuildInfo{
				BuildInfo: &debug.BuildInfo{
					GoVersion: goCompiledVersion,
					Main:      debug.Module{Path: "github.com/anchore/syft", Version: "(devel)"},
					Settings: []debug.BuildSetting{
						{Key: "GOARCH", Value: archDetails},
						{Key: "GOOS", Value: "darwin"},
						{Key: "GOAMD64", Value: "v1"},
						{Key: "vcs.revision", Value: "41bc6bb410352845f22766e27dd48ba93aa825a4"},
						{Key: "vcs.time", Value: "2022-10-14T19:54:57Z"},
					},
				},
				cryptoSettings: nil,
				arch:           archDetails,
			},
			expected: []pkg.Package{
				{
					Name:     "github.com/anchore/syft",
					Language: pkg.Go,
					Type:     pkg.GoModulePkg,
					Version:  "v0.0.0-20221014195457-41bc6bb41035",
					PURL:     "pkg:golang/github.com/anchore/syft@v0.0.0-20221014195457-41bc6bb41035",
					Locations: file.NewLocationSet(
						file.NewLocationFromCoordinates(
							file.NewCoordinates("/a-path", "layer-id"),
						).WithAnnotation(pkg.EvidenceAnnotationKey, pkg.PrimaryEvidenceAnnotation),
					),
					Metadata: pkg.GolangBinaryBuildinfoEntry{
						GoCompiledVersion: goCompiledVersion,
						Architecture:      archDetails,
						BuildSettings: []pkg.KeyValue{
							{
								Key:   "GOARCH",
								Value: archDetails,
							},
							{
								Key:   "GOOS",
								Value: "darwin",
							},
							{
								Key:   "GOAMD64",
								Value: "v1",
							},
							{
								Key:   "vcs.revision",
								Value: "41bc6bb410352845f22766e27dd48ba93aa825a4",
							},
							{
								Key:   "vcs.time",
								Value: "2022-10-14T19:54:57Z",
							},
						},
						MainModule: "github.com/anchore/syft",
					},
				},
			},
		},
		{
			name: "parse a populated mod string and returns packages but no source info",
			mod: &extendedBuildInfo{
				BuildInfo: &debug.BuildInfo{
					GoVersion: goCompiledVersion,
					Main:      debug.Module{Path: "github.com/anchore/syft", Version: "(devel)"},
					Settings: []debug.BuildSetting{
						{Key: "GOARCH", Value: archDetails},
						{Key: "GOOS", Value: "darwin"},
						{Key: "GOAMD64", Value: "v1"},
					},
					Deps: []*debug.Module{
						{
							Path:    "github.com/adrg/xdg",
							Version: "v0.2.1",
							Sum:     "h1:VSVdnH7cQ7V+B33qSJHTCRlNgra1607Q8PzEmnvb2Ic=",
						},
						{
							Path:    "github.com/anchore/client-go",
							Version: "v0.0.0-20210222170800-9c70f9b80bcf",
							Sum:     "h1:DYssiUV1pBmKqzKsm4mqXx8artqC0Q8HgZsVI3lMsAg=",
						},
					},
				},
				cryptoSettings: nil,
				arch:           archDetails,
			},
			expected: []pkg.Package{
				{
					Name:     "github.com/adrg/xdg",
					Version:  "v0.2.1",
					PURL:     "pkg:golang/github.com/adrg/xdg@v0.2.1",
					Language: pkg.Go,
					Type:     pkg.GoModulePkg,
					Locations: file.NewLocationSet(
						file.NewLocationFromCoordinates(
							file.NewCoordinates("/a-path", "layer-id"),
						).WithAnnotation(pkg.EvidenceAnnotationKey, pkg.PrimaryEvidenceAnnotation),
					),
					Metadata: pkg.GolangBinaryBuildinfoEntry{
						GoCompiledVersion: goCompiledVersion,
						Architecture:      archDetails,
						H1Digest:          "h1:VSVdnH7cQ7V+B33qSJHTCRlNgra1607Q8PzEmnvb2Ic=",
						MainModule:        "github.com/anchore/syft",
					},
				},
				{
					Name:     "github.com/anchore/client-go",
					Version:  "v0.0.0-20210222170800-9c70f9b80bcf",
					PURL:     "pkg:golang/github.com/anchore/client-go@v0.0.0-20210222170800-9c70f9b80bcf",
					Language: pkg.Go,
					Type:     pkg.GoModulePkg,
					Locations: file.NewLocationSet(
						file.NewLocationFromCoordinates(
							file.NewCoordinates("/a-path", "layer-id"),
						).WithAnnotation(pkg.EvidenceAnnotationKey, pkg.PrimaryEvidenceAnnotation),
					),
					Metadata: pkg.GolangBinaryBuildinfoEntry{
						GoCompiledVersion: goCompiledVersion,
						Architecture:      archDetails,
						H1Digest:          "h1:DYssiUV1pBmKqzKsm4mqXx8artqC0Q8HgZsVI3lMsAg=",
						MainModule:        "github.com/anchore/syft",
					},
				},
				unmodifiedMain,
			},
		},
		{
			name: "parse a populated mod string and returns packages when a replace directive exists",
			mod: &extendedBuildInfo{
				BuildInfo: &debug.BuildInfo{
					GoVersion: goCompiledVersion,
					Main:      debug.Module{Path: "github.com/anchore/syft", Version: "(devel)"},
					Settings: []debug.BuildSetting{
						{Key: "GOARCH", Value: archDetails},
						{Key: "GOOS", Value: "darwin"},
						{Key: "GOAMD64", Value: "v1"},
					},
					Deps: []*debug.Module{
						{
							Path:    "golang.org/x/sys",
							Version: "v0.0.0-20211006194710-c8a6f5223071",
							Sum:     "h1:PjhxBct4MZii8FFR8+oeS7QOvxKOTZXgk63EU2XpfJE=",
						},
						{
							Path:    "golang.org/x/term",
							Version: "v0.0.0-20210927222741-03fcf44c2211",
							Sum:     "h1:PjhxBct4MZii8FFR8+oeS7QOvxKOTZXgk63EU2XpfJE=",
							Replace: &debug.Module{
								Path:    "golang.org/x/term",
								Version: "v0.0.0-20210916214954-140adaaadfaf",
								Sum:     "h1:Ihq/mm/suC88gF8WFcVwk+OV6Tq+wyA1O0E5UEvDglI=",
							},
						},
					},
				},
				cryptoSettings: nil,
				arch:           archDetails,
			},
			expected: []pkg.Package{
				{
					Name:     "golang.org/x/sys",
					Version:  "v0.0.0-20211006194710-c8a6f5223071",
					PURL:     "pkg:golang/golang.org/x/sys@v0.0.0-20211006194710-c8a6f5223071",
					Language: pkg.Go,
					Type:     pkg.GoModulePkg,
					Locations: file.NewLocationSet(
						file.NewLocationFromCoordinates(
							file.NewCoordinates("/a-path", "layer-id"),
						).WithAnnotation(pkg.EvidenceAnnotationKey, pkg.PrimaryEvidenceAnnotation),
					),
					Metadata: pkg.GolangBinaryBuildinfoEntry{
						GoCompiledVersion: goCompiledVersion,
						Architecture:      archDetails,
						H1Digest:          "h1:PjhxBct4MZii8FFR8+oeS7QOvxKOTZXgk63EU2XpfJE=",
						MainModule:        "github.com/anchore/syft",
					}},
				{
					Name:     "golang.org/x/term",
					Version:  "v0.0.0-20210916214954-140adaaadfaf",
					PURL:     "pkg:golang/golang.org/x/term@v0.0.0-20210916214954-140adaaadfaf",
					Language: pkg.Go,
					Type:     pkg.GoModulePkg,
					Locations: file.NewLocationSet(
						file.NewLocationFromCoordinates(
							file.NewCoordinates("/a-path", "layer-id"),
						).WithAnnotation(pkg.EvidenceAnnotationKey, pkg.PrimaryEvidenceAnnotation),
					),
					Metadata: pkg.GolangBinaryBuildinfoEntry{
						GoCompiledVersion: goCompiledVersion,
						Architecture:      archDetails,
						H1Digest:          "h1:Ihq/mm/suC88gF8WFcVwk+OV6Tq+wyA1O0E5UEvDglI=",
						MainModule:        "github.com/anchore/syft",
					},
				},
				unmodifiedMain,
			},
		},
		{
			name: "parse a populated mod string and returns packages when a replace directive and synthetic main module 'command line arguments' exists",
			mod: &extendedBuildInfo{
				BuildInfo: &debug.BuildInfo{
					GoVersion: goCompiledVersion,
					Main:      debug.Module{Path: "command-line-arguments", Version: devel},
					Settings: []debug.BuildSetting{
						{Key: "GOARCH", Value: archDetails},
						{Key: "GOOS", Value: "linux"},
						{Key: "GOAMD64", Value: "v1"},
					},
					Path: "command-line-arguments",
					Deps: []*debug.Module{
						{
							Path:    "example.com/mylib",
							Version: "v0.0.0",
							Replace: &debug.Module{
								Path:    "./mylib",
								Version: devel,
							},
						},
						{
							Path:    "command-line-arguments",
							Version: devel,
						},
					},
				},
				cryptoSettings: nil,
				arch:           archDetails,
			},
			expected: []pkg.Package{
				{
					Name:     "example.com/mylib",
					Version:  "",
					PURL:     "pkg:golang/example.com/mylib",
					Language: pkg.Go,
					Type:     pkg.GoModulePkg,
					Locations: file.NewLocationSet(
						file.NewLocationFromCoordinates(
							file.NewCoordinates("/a-path", "layer-id"),
						).WithAnnotation(pkg.EvidenceAnnotationKey, pkg.PrimaryEvidenceAnnotation),
					),
					Metadata: pkg.GolangBinaryBuildinfoEntry{
						GoCompiledVersion: goCompiledVersion,
						Architecture:      archDetails,
						H1Digest:          "",
						MainModule:        "command-line-arguments",
					},
				},
				{
					Name:     "command-line-arguments",
					Version:  "",
					PURL:     "pkg:golang/command-line-arguments",
					Language: pkg.Go,
					Type:     pkg.GoModulePkg,
					Locations: file.NewLocationSet(
						file.NewLocationFromCoordinates(
							file.NewCoordinates("/a-path", "layer-id"),
						).WithAnnotation(pkg.EvidenceAnnotationKey, pkg.PrimaryEvidenceAnnotation),
					),
					Metadata: pkg.GolangBinaryBuildinfoEntry{
						BuildSettings: pkg.KeyValues{
							{Key: "GOARCH", Value: "amd64"},
							{Key: "GOOS", Value: "linux"},
							{Key: "GOAMD64", Value: "v1"},
						},
						GoCompiledVersion: goCompiledVersion,
						Architecture:      archDetails,
						H1Digest:          "",
						MainModule:        "command-line-arguments",
					},
				},
			},
		},
		{
			name: "parse main mod and replace devel with pattern from binary contents",
			cfg: func() *CatalogerConfig {
				c := DefaultCatalogerConfig()
				// off by default
				assert.False(t, c.MainModuleVersion.FromContents)
				// override to true for this test
				c.MainModuleVersion.FromContents = true
				return &c
			}(),
			mod: &extendedBuildInfo{
				BuildInfo: &debug.BuildInfo{
					GoVersion: goCompiledVersion,
					Main:      debug.Module{Path: "github.com/anchore/syft", Version: "(devel)"},
					Settings: []debug.BuildSetting{
						{Key: "GOARCH", Value: archDetails},
						{Key: "GOOS", Value: "darwin"},
						{Key: "GOAMD64", Value: "v1"},
						{Key: "vcs.time", Value: "2022-10-14T19:54:57Z"}, // important! missing revision
						{Key: "-ldflags", Value: `build	-ldflags="-w -s -extldflags '-static' -X blah=foobar`},
					},
				},
				cryptoSettings: nil,
				arch:           archDetails,
			},
			binaryContent: "\x00v1.0.0-somethingelse+incompatible\x00",
			expected: []pkg.Package{
				{
					Name:     "github.com/anchore/syft",
					Language: pkg.Go,
					Type:     pkg.GoModulePkg,
					Version:  "v1.0.0-somethingelse+incompatible",
					PURL:     "pkg:golang/github.com/anchore/syft@v1.0.0-somethingelse%2Bincompatible",
					Locations: file.NewLocationSet(
						file.NewLocationFromCoordinates(
							file.NewCoordinates("/a-path", "layer-id"),
						).WithAnnotation(pkg.EvidenceAnnotationKey, pkg.PrimaryEvidenceAnnotation),
					),
					Metadata: pkg.GolangBinaryBuildinfoEntry{
						GoCompiledVersion: goCompiledVersion,
						Architecture:      archDetails,
						BuildSettings: []pkg.KeyValue{
							{
								Key:   "GOARCH",
								Value: archDetails,
							},
							{
								Key:   "GOOS",
								Value: "darwin",
							},
							{
								Key:   "GOAMD64",
								Value: "v1",
							},
							{
								Key:   "vcs.time",
								Value: "2022-10-14T19:54:57Z",
							},
							{
								Key:   "-ldflags",
								Value: `build	-ldflags="-w -s -extldflags '-static' -X blah=foobar`,
							},
						},
						MainModule: "github.com/anchore/syft",
					},
				},
			},
		},
		{
			name: "parse a mod with go experiments",
			mod: &extendedBuildInfo{
				BuildInfo: &debug.BuildInfo{
					GoVersion: "go1.22.2 X:nocoverageredesign,noallocheaders,noexectracer2",
					Main:      debug.Module{Path: "github.com/anchore/syft", Version: "(devel)"},
					Settings: []debug.BuildSetting{
						{Key: "GOARCH", Value: archDetails},
						{Key: "GOOS", Value: "darwin"},
						{Key: "GOAMD64", Value: "v1"},
					},
				},
				cryptoSettings: nil,
				arch:           archDetails,
			},
			expected: []pkg.Package{{
				Name:     "github.com/anchore/syft",
				Language: pkg.Go,
				Type:     pkg.GoModulePkg,
				Version:  "", // this was (devel) but we cleared it explicitly
				PURL:     "pkg:golang/github.com/anchore/syft",
				Locations: file.NewLocationSet(
					file.NewLocationFromCoordinates(
						file.NewCoordinates("/a-path", "layer-id"),
					).WithAnnotation(pkg.EvidenceAnnotationKey, pkg.PrimaryEvidenceAnnotation),
				),
				Metadata: pkg.GolangBinaryBuildinfoEntry{
					GoCompiledVersion: "go1.22.2",
					Architecture:      archDetails,
					BuildSettings:     defaultBuildSettings,
					MainModule:        "github.com/anchore/syft",
					GoExperiments:     []string{"nocoverageredesign", "noallocheaders", "noexectracer2"},
				},
			}},
		},
		{
			name: "parse a mod from path (partial build of package)",
			mod: &extendedBuildInfo{
				BuildInfo: &debug.BuildInfo{
					GoVersion: "go1.22.2",
					Main:      debug.Module{Path: "command-line-arguments"},
					Settings: []debug.BuildSetting{
						{
							Key:   "-ldflags",
							Value: `build	-ldflags="-w -s     -X github.com/kuskoman/logstash-exporter/config.Version=v1.7.0     -X github.com/kuskoman/logstash-exporter/config.GitCommit=db696dbcfe5a91d288d5ad44ce8ccbea97e65978     -X github.com/kuskoman/logstash-exporter/config.BuildDate=2024-07-17T08:12:17Z"`,
						},
						{Key: "GOARCH", Value: archDetails},
						{Key: "GOOS", Value: "darwin"},
						{Key: "GOAMD64", Value: "v1"},
					},
					Deps: []*debug.Module{
						{
							Path:    "github.com/kuskoman/something-else",
							Version: "v1.2.3",
						},
						{
							Path:    "github.com/kuskoman/logstash-exporter",
							Version: "(devel)",
						},
					},
				},
				arch: archDetails,
			},
			expected: []pkg.Package{
				{
					Name:     "github.com/kuskoman/something-else",
					Language: pkg.Go,
					Type:     pkg.GoModulePkg,
					Version:  "v1.2.3",
					PURL:     "pkg:golang/github.com/kuskoman/something-else@v1.2.3",
					Locations: file.NewLocationSet(
						file.NewLocationFromCoordinates(
							file.NewCoordinates("/a-path", "layer-id"),
						).WithAnnotation(pkg.EvidenceAnnotationKey, pkg.PrimaryEvidenceAnnotation),
					),
					Metadata: pkg.GolangBinaryBuildinfoEntry{
						GoCompiledVersion: "go1.22.2",
						Architecture:      archDetails,
						MainModule:        "github.com/kuskoman/logstash-exporter", // correctly attached the main module
					},
				},
				{
					Name:     "github.com/kuskoman/logstash-exporter",
					Language: pkg.Go,
					Type:     pkg.GoModulePkg,
					Version:  "v1.7.0",
					PURL:     "pkg:golang/github.com/kuskoman/logstash-exporter@v1.7.0",
					Locations: file.NewLocationSet(
						file.NewLocationFromCoordinates(
							file.NewCoordinates("/a-path", "layer-id"),
						).WithAnnotation(pkg.EvidenceAnnotationKey, pkg.PrimaryEvidenceAnnotation),
					),
					Metadata: pkg.GolangBinaryBuildinfoEntry{
						GoCompiledVersion: "go1.22.2",
						BuildSettings: []pkg.KeyValue{
							{
								Key:   "-ldflags",
								Value: `build	-ldflags="-w -s     -X github.com/kuskoman/logstash-exporter/config.Version=v1.7.0     -X github.com/kuskoman/logstash-exporter/config.GitCommit=db696dbcfe5a91d288d5ad44ce8ccbea97e65978     -X github.com/kuskoman/logstash-exporter/config.BuildDate=2024-07-17T08:12:17Z"`,
							},
							{
								Key:   "GOARCH",
								Value: "amd64",
							},
							{
								Key:   "GOOS",
								Value: "darwin",
							},
							{
								Key:   "GOAMD64",
								Value: "v1",
							},
						},
						Architecture: archDetails,
						MainModule:   "github.com/kuskoman/logstash-exporter",
					},
				},
			},
		},
		{
			name: "infer main module and version from sibling ldflags when main module is missing (docker cli)",
			mod: &extendedBuildInfo{
				BuildInfo: &debug.BuildInfo{
					GoVersion: "go1.26.10",
					Path:      "github.com/docker/cli/cmd/docker",
					Settings: []debug.BuildSetting{
						{
							Key:   "-ldflags",
							Value: ` -X "github.com/docker/cli/cli/version.GitCommit=5457199" -X "github.com/docker/cli/cli/version.BuildTime=2026-11-03T21:42:08Z" -X "github.com/docker/cli/cli/version.Version=29.9.3" -linkmode external -extldflags -static`,
						},
						{Key: "GOARCH", Value: archDetails},
						{Key: "GOOS", Value: "linux"},
						{Key: "GOAMD64", Value: "v1"},
					},
				},
				arch: archDetails,
			},
			expected: []pkg.Package{
				{
					Name:     "github.com/docker/cli",
					Language: pkg.Go,
					Type:     pkg.GoModulePkg,
					Version:  "v29.9.3",
					PURL:     "pkg:golang/github.com/docker/cli@v29.9.3",
					Locations: file.NewLocationSet(
						file.NewLocationFromCoordinates(
							file.NewCoordinates("/a-path", "layer-id"),
						).WithAnnotation(pkg.EvidenceAnnotationKey, pkg.PrimaryEvidenceAnnotation),
					),
					Metadata: pkg.GolangBinaryBuildinfoEntry{
						GoCompiledVersion: "go1.26.10",
						Architecture:      archDetails,
						BuildSettings: []pkg.KeyValue{
							{
								Key:   "-ldflags",
								Value: ` -X "github.com/docker/cli/cli/version.GitCommit=5457199" -X "github.com/docker/cli/cli/version.BuildTime=2026-11-03T21:42:08Z" -X "github.com/docker/cli/cli/version.Version=29.9.3" -linkmode external -extldflags -static`,
							},
							{Key: "GOARCH", Value: archDetails},
							{Key: "GOOS", Value: "linux"},
							{Key: "GOAMD64", Value: "v1"},
						},
						MainModule: "github.com/docker/cli",
					},
				},
			},
		},
		{
			name: "infer main module and version from sibling ldflags on vanity domain when main module is missing",
			mod: &extendedBuildInfo{
				BuildInfo: &debug.BuildInfo{
					GoVersion: goCompiledVersion,
					Path:      "k8s.io/kubernetes/cmd/kubectl",
					Settings: []debug.BuildSetting{
						{Key: "-ldflags", Value: `-X 'k8s.io/kubernetes/pkg/version.gitVersion=v1.31.0'`},
						{Key: "GOARCH", Value: archDetails},
					},
				},
				arch: archDetails,
			},
			expected: []pkg.Package{
				{
					Name:     "k8s.io/kubernetes",
					Language: pkg.Go,
					Type:     pkg.GoModulePkg,
					Version:  "v1.31.0",
					PURL:     "pkg:golang/k8s.io/kubernetes@v1.31.0",
					Locations: file.NewLocationSet(
						file.NewLocationFromCoordinates(
							file.NewCoordinates("/a-path", "layer-id"),
						).WithAnnotation(pkg.EvidenceAnnotationKey, pkg.PrimaryEvidenceAnnotation),
					),
					Metadata: pkg.GolangBinaryBuildinfoEntry{
						GoCompiledVersion: goCompiledVersion,
						Architecture:      archDetails,
						BuildSettings: []pkg.KeyValue{
							{Key: "-ldflags", Value: `-X 'k8s.io/kubernetes/pkg/version.gitVersion=v1.31.0'`},
							{Key: "GOARCH", Value: archDetails},
						},
						MainModule: "k8s.io/kubernetes",
					},
				},
			},
		},
		{
			name: "do not infer main module across repository boundary when main module is missing",
			mod: &extendedBuildInfo{
				BuildInfo: &debug.BuildInfo{
					GoVersion: goCompiledVersion,
					Path:      "github.com/foo/baz/cmd/baz",
					Settings: []debug.BuildSetting{
						{Key: "-ldflags", Value: `-X github.com/foo/bar/version.Version=1.2.0`},
						{Key: "GOARCH", Value: archDetails},
					},
				},
				arch: archDetails,
			},
			expected: []pkg.Package{
				{
					Name:     "github.com/foo/baz/cmd/baz",
					Language: pkg.Go,
					Type:     pkg.GoModulePkg,
					Version:  "",
					PURL:     "pkg:golang/github.com/foo/baz/cmd/baz",
					Locations: file.NewLocationSet(
						file.NewLocationFromCoordinates(
							file.NewCoordinates("/a-path", "layer-id"),
						).WithAnnotation(pkg.EvidenceAnnotationKey, pkg.PrimaryEvidenceAnnotation),
					),
					Metadata: pkg.GolangBinaryBuildinfoEntry{
						GoCompiledVersion: goCompiledVersion,
						Architecture:      archDetails,
						BuildSettings: []pkg.KeyValue{
							{Key: "-ldflags", Value: `-X github.com/foo/bar/version.Version=1.2.0`},
							{Key: "GOARCH", Value: archDetails},
						},
						MainModule: "github.com/foo/baz/cmd/baz",
					},
				},
			},
		},
		{
			name: "do not rewrite explicit main module from sibling ldflags",
			mod: &extendedBuildInfo{
				BuildInfo: &debug.BuildInfo{
					GoVersion: goCompiledVersion,
					Path:      "github.com/foo/bar/submod/cmd/tool",
					Main:      debug.Module{Path: "github.com/foo/bar/submod", Version: devel},
					Settings: []debug.BuildSetting{
						{Key: "-ldflags", Value: `-X github.com/foo/bar/version.Version=1.2.3`},
						{Key: "GOARCH", Value: archDetails},
					},
				},
				arch: archDetails,
			},
			expected: []pkg.Package{
				{
					Name:     "github.com/foo/bar/submod",
					Language: pkg.Go,
					Type:     pkg.GoModulePkg,
					Version:  "",
					PURL:     "pkg:golang/github.com/foo/bar/submod",
					Locations: file.NewLocationSet(
						file.NewLocationFromCoordinates(
							file.NewCoordinates("/a-path", "layer-id"),
						).WithAnnotation(pkg.EvidenceAnnotationKey, pkg.PrimaryEvidenceAnnotation),
					),
					Metadata: pkg.GolangBinaryBuildinfoEntry{
						GoCompiledVersion: goCompiledVersion,
						Architecture:      archDetails,
						BuildSettings: []pkg.KeyValue{
							{Key: "-ldflags", Value: `-X github.com/foo/bar/version.Version=1.2.3`},
							{Key: "GOARCH", Value: archDetails},
						},
						MainModule: "github.com/foo/bar/submod",
					},
				},
			},
		},
		{
			name: "do not infer main module from ldflags when FromLDFlags is disabled",
			cfg: func() *CatalogerConfig {
				c := DefaultCatalogerConfig()
				c.MainModuleVersion.FromLDFlags = false
				return &c
			}(),
			mod: &extendedBuildInfo{
				BuildInfo: &debug.BuildInfo{
					GoVersion: "go1.26.10",
					Path:      "github.com/docker/cli/cmd/docker",
					Settings: []debug.BuildSetting{
						{Key: "-ldflags", Value: `-X "github.com/docker/cli/cli/version.Version=29.9.3"`},
						{Key: "GOARCH", Value: archDetails},
					},
				},
				arch: archDetails,
			},
			expected: []pkg.Package{
				{
					Name:     "github.com/docker/cli/cmd/docker",
					Language: pkg.Go,
					Type:     pkg.GoModulePkg,
					Version:  "",
					PURL:     "pkg:golang/github.com/docker/cli/cmd/docker",
					Locations: file.NewLocationSet(
						file.NewLocationFromCoordinates(
							file.NewCoordinates("/a-path", "layer-id"),
						).WithAnnotation(pkg.EvidenceAnnotationKey, pkg.PrimaryEvidenceAnnotation),
					),
					Metadata: pkg.GolangBinaryBuildinfoEntry{
						GoCompiledVersion: "go1.26.10",
						Architecture:      archDetails,
						BuildSettings: []pkg.KeyValue{
							{Key: "-ldflags", Value: `-X "github.com/docker/cli/cli/version.Version=29.9.3"`},
							{Key: "GOARCH", Value: archDetails},
						},
						MainModule: "github.com/docker/cli/cmd/docker",
					},
				},
			},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			for i := range test.expected {
				p := &test.expected[i]
				p.SetID()
			}
			location := file.NewLocationFromCoordinates(
				file.NewCoordinates("/a-path", "layer-id"),
			)

			if test.cfg == nil {
				c := DefaultCatalogerConfig()
				test.cfg = &c
			}

			c := newGoBinaryCataloger(*test.cfg)
			reader, err := unionreader.GetUnionReader(io.NopCloser(strings.NewReader(test.binaryContent)))
			require.NoError(t, err)
			mainPkg, pkgs := c.buildGoPkgInfo(context.Background(), fileresolver.Empty{}, location, test.mod, test.mod.arch, reader)
			if mainPkg != nil {
				pkgs = append(pkgs, *mainPkg)
			}
			require.Len(t, pkgs, len(test.expected))
			for i, p := range pkgs {
				pkgtest.AssertPackagesEqual(t, test.expected[i], p)
			}
		})
	}
}

func Test_extractVersionFromLDFlags(t *testing.T) {
	tests := []struct {
		name             string
		mainModule       string
		ldflags          string
		wantMajorVersion string
		wantFullVersion  string
	}{
		{
			name:    "empty ldflags",
			ldflags: "",
		},
		{
			name:             "syft ldflags",
			mainModule:       "github.com/anchore/syft",
			ldflags:          `	build	-ldflags="-w -s -extldflags '-static' -X github.com/anchore/syft/internal/version.version=0.79.0 -X github.com/anchore/syft/internal/version.gitCommit=b2b332e8b2b66af0905e98b54ebd713a922be1a8 -X github.com/anchore/syft/internal/version.buildDate=2023-04-21T16:20:25Z -X github.com/anchore/syft/internal/version.gitDescription=v0.79.0 "`,
			wantMajorVersion: "0",
			wantFullVersion:  "v0.79.0",
		},
		{
			name:       "kubectl ldflags",
			mainModule: "k8s.io/kubernetes/vendor/k8s.io/client-go",
			ldflags: `	build	-asmflags=all=-trimpath=/workspace/src/k8s.io/kubernetes/_output/dockerized/go/src/k8s.io/kubernetes
	build	-compiler=gc
	build	-gcflags="all=-trimpath=/workspace/src/k8s.io/kubernetes/_output/dockerized/go/src/k8s.io/kubernetes "
	build	-ldflags="all=-X 'k8s.io/kubernetes/vendor/k8s.io/client-go/pkg/version.buildDate=2023-04-12T12:16:51Z' -X 'k8s.io/kubernetes/vendor/k8s.io/component-base/version.buildDate=2023-04-12T12:16:51Z' -X 'k8s.io/client-go/pkg/version.buildDate=2023-04-12T12:16:51Z' -X 'k8s.io/component-base/version.buildDate=2023-04-12T12:16:51Z' -X 'k8s.io/kubernetes/vendor/k8s.io/client-go/pkg/version.gitCommit=a1a87a0a2bcd605820920c6b0e618a8ab7d117d4' -X 'k8s.io/kubernetes/vendor/k8s.io/component-base/version.gitCommit=a1a87a0a2bcd605820920c6b0e618a8ab7d117d4' -X 'k8s.io/client-go/pkg/version.gitCommit=a1a87a0a2bcd605820920c6b0e618a8ab7d117d4' -X 'k8s.io/component-base/version.gitCommit=a1a87a0a2bcd605820920c6b0e618a8ab7d117d4' -X 'k8s.io/kubernetes/vendor/k8s.io/client-go/pkg/version.gitTreeState=clean' -X 'k8s.io/kubernetes/vendor/k8s.io/component-base/version.gitTreeState=clean' -X 'k8s.io/client-go/pkg/version.gitTreeState=clean' -X 'k8s.io/component-base/version.gitTreeState=clean' -X 'k8s.io/kubernetes/vendor/k8s.io/client-go/pkg/version.gitVersion=v1.25.9' -X 'k8s.io/kubernetes/vendor/k8s.io/component-base/version.gitVersion=v1.25.9' -X 'k8s.io/client-go/pkg/version.gitVersion=v1.25.9' -X 'k8s.io/component-base/version.gitVersion=v1.25.9' -X 'k8s.io/kubernetes/vendor/k8s.io/client-go/pkg/version.gitMajor=1' -X 'k8s.io/kubernetes/vendor/k8s.io/component-base/version.gitMajor=1' -X 'k8s.io/client-go/pkg/version.gitMajor=1' -X 'k8s.io/component-base/version.gitMajor=1' -X 'k8s.io/kubernetes/vendor/k8s.io/client-go/pkg/version.gitMinor=25' -X 'k8s.io/kubernetes/vendor/k8s.io/component-base/version.gitMinor=25' -X 'k8s.io/client-go/pkg/version.gitMinor=25' -X 'k8s.io/component-base/version.gitMinor=25'  -s -w"`,
			wantMajorVersion: "1",
			wantFullVersion:  "v1.25.9",
		},
		{
			name:             "nerdctl ldflags",
			mainModule:       "github.com/containerd/nerdctl",
			ldflags:          `	build	-ldflags="-s -w -X github.com/containerd/nerdctl/pkg/version.Version=v1.3.1 -X github.com/containerd/nerdctl/pkg/version.Revision=b224b280ff3086516763c7335fc0e0997aca617a"`,
			wantMajorVersion: "1",
			wantFullVersion:  "v1.3.1",
		},
		{
			name:             "limactl ldflags",
			mainModule:       "github.com/lima-vm/lima",
			ldflags:          `	build	-ldflags="-s -w -X github.com/lima-vm/lima/pkg/version.Version=v0.15.1"`,
			wantMajorVersion: "0",
			wantFullVersion:  "v0.15.1",
		},
		{
			name:             "terraform ldflags",
			mainModule:       "github.com/hashicorp/terraform",
			ldflags:          `	build	-ldflags="-w -s -X 'github.com/hashicorp/terraform/version.Version=1.4.6' -X 'github.com/hashicorp/terraform/version.Prerelease='"`,
			wantMajorVersion: "1",
			wantFullVersion:  "v1.4.6",
		},
		{
			name:       "kube-apiserver ldflags",
			mainModule: "k8s.io/kubernetes/vendor/k8s.io/client-go",
			ldflags: `	build	-asmflags=all=-trimpath=/workspace/src/k8s.io/kubernetes/_output/dockerized/go/src/k8s.io/kubernetes
	build	-buildmode=exe
	build	-compiler=gc
	build	-gcflags="all=-trimpath=/workspace/src/k8s.io/kubernetes/_output/dockerized/go/src/k8s.io/kubernetes "
	build	-ldflags="all=-X 'k8s.io/kubernetes/vendor/k8s.io/client-go/pkg/version.buildDate=2023-04-14T13:14:42Z' -X 'k8s.io/kubernetes/vendor/k8s.io/component-base/version.buildDate=2023-04-14T13:14:42Z' -X 'k8s.io/client-go/pkg/version.buildDate=2023-04-14T13:14:42Z' -X 'k8s.io/component-base/version.buildDate=2023-04-14T13:14:42Z' -X 'k8s.io/kubernetes/vendor/k8s.io/client-go/pkg/version.gitCommit=4c9411232e10168d7b050c49a1b59f6df9d7ea4b' -X 'k8s.io/kubernetes/vendor/k8s.io/component-base/version.gitCommit=4c9411232e10168d7b050c49a1b59f6df9d7ea4b' -X 'k8s.io/client-go/pkg/version.gitCommit=4c9411232e10168d7b050c49a1b59f6df9d7ea4b' -X 'k8s.io/component-base/version.gitCommit=4c9411232e10168d7b050c49a1b59f6df9d7ea4b' -X 'k8s.io/kubernetes/vendor/k8s.io/client-go/pkg/version.gitTreeState=clean' -X 'k8s.io/kubernetes/vendor/k8s.io/component-base/version.gitTreeState=clean' -X 'k8s.io/client-go/pkg/version.gitTreeState=clean' -X 'k8s.io/component-base/version.gitTreeState=clean' -X 'k8s.io/kubernetes/vendor/k8s.io/client-go/pkg/version.gitVersion=v1.27.1' -X 'k8s.io/kubernetes/vendor/k8s.io/component-base/version.gitVersion=v1.27.1' -X 'k8s.io/client-go/pkg/version.gitVersion=v1.27.1' -X 'k8s.io/component-base/version.gitVersion=v1.27.1' -X 'k8s.io/kubernetes/vendor/k8s.io/client-go/pkg/version.gitMajor=1' -X 'k8s.io/kubernetes/vendor/k8s.io/component-base/version.gitMajor=1' -X 'k8s.io/client-go/pkg/version.gitMajor=1' -X 'k8s.io/component-base/version.gitMajor=1' -X 'k8s.io/kubernetes/vendor/k8s.io/client-go/pkg/version.gitMinor=27' -X 'k8s.io/kubernetes/vendor/k8s.io/component-base/version.gitMinor=27' -X 'k8s.io/client-go/pkg/version.gitMinor=27' -X 'k8s.io/component-base/version.gitMinor=27'  -s -w"`,
			wantMajorVersion: "1",
			wantFullVersion:  "v1.27.1",
		},
		{
			name:       "prometheus ldflags",
			mainModule: "github.com/prometheus/common",
			ldflags: `	build	-ldflags="-X github.com/prometheus/common/version.Version=2.44.0 -X github.com/prometheus/common/version.Revision=1ac5131f698ebc60f13fe2727f89b115a41f6558 -X github.com/prometheus/common/version.Branch=HEAD -X github.com/prometheus/common/version.BuildUser=root@739e8181c5db -X github.com/prometheus/common/version.BuildDate=20230514-06:18:11  -extldflags '-static'"
	build	-tags=netgo,builtinassets,stringlabels`,
			wantMajorVersion: "2",
			wantFullVersion:  "v2.44.0",
		},
		{
			name:       "influxdb ldflags",
			mainModule: "github.com/influxdata/influxdb-client-go/v2",
			ldflags: `	build	-ldflags="-s -w -X main.version=v2.7.1 -X main.commit=407fa622e9 -X main.date=2023-04-28T13:24:27Z -linkmode=external -extld=/musl/x86_64/bin/musl-gcc -extldflags '-fno-PIC -static-pie -Wl,-z,stack-size=8388608'"
	build	-tags=assets,sqlite_foreign_keys,sqlite_json,static_build,noasm`,
			wantMajorVersion: "2",
			wantFullVersion:  "v2.7.1",
		},
		{
			name:             "gitea ldflags",
			mainModule:       "code.gitea.io/gitea",
			ldflags:          `	build	-ldflags=" -X \"main.MakeVersion=GNU Make 4.1\" -X \"main.Version=1.19.3\" -X \"main.Tags=bindata sqlite sqlite_unlock_notify\" "`,
			wantMajorVersion: "1",
			wantFullVersion:  "v1.19.3",
		},
		{
			name:             "docker sbom cli ldflags",
			mainModule:       "github.com/docker/sbom-cli-plugin",
			ldflags:          `	build	-ldflags="-w -s -extldflags '-static' -X github.com/docker/sbom-cli-plugin/internal/version.version=0.6.1-SNAPSHOT-02cf1c8 -X github.com/docker/sbom-cli-plugin/internal/version.gitCommit=02cf1c888ad6662109ac6e3be618392514a56316 -X github.com/docker/sbom-cli-plugin/internal/version.gitDescription=v0.6.1-dirty "`,
			wantMajorVersion: "0",
			wantFullVersion:  "v0.6.1-SNAPSHOT-02cf1c8",
		},
		{
			name:             "docker scout ldflags",
			mainModule:       "github.com/docker/scout-cli-plugin",
			ldflags:          `	build	-ldflags="-w -s -extldflags '-static' -X github.com/docker/scout-cli-plugin/internal.version=0.10.0 "`,
			wantMajorVersion: "0",
			wantFullVersion:  "v0.10.0",
		},
		{
			name:             "influx telegraf ldflags",
			mainModule:       "github.com/influxdata/telegraf",
			ldflags:          `	build	-ldflags="-w -s -X github.com/influxdata/telegraf/internal.Commit=a3a884a1 -X github.com/influxdata/telegraf/internal.Branch=HEAD -X github.com/influxdata/telegraf/internal.Version=1.26.2"`,
			wantMajorVersion: "1",
			wantFullVersion:  "v1.26.2",
		},
		{
			name:             "argocd ldflags",
			mainModule:       "github.com/argoproj/argo-cd/v2",
			ldflags:          `	build	-ldflags="-X github.com/argoproj/argo-cd/v2/common.version=2.7.2 -X github.com/argoproj/argo-cd/v2/common.buildDate=2023-05-12T14:06:49Z -X github.com/argoproj/argo-cd/v2/common.gitCommit=cbee7e6011407ed2d1066c482db74e97e0cc6bdb -X github.com/argoproj/argo-cd/v2/common.gitTreeState=clean -X github.com/argoproj/argo-cd/v2/common.kubectlVersion=v0.24.2 -extldflags=\"-static\""`,
			wantMajorVersion: "2",
			wantFullVersion:  "v2.7.2",
		},
		{
			name:             "kustomize ldflags",
			mainModule:       "sigs.k8s.io/kustomize/api",
			ldflags:          `	build	-ldflags="-s -X sigs.k8s.io/kustomize/api/provenance.version=kustomize/v4.5.7 -X sigs.k8s.io/kustomize/api/provenance.gitCommit=56d82a8378dfc8dc3b3b1085e5a6e67b82966bd7 -X sigs.k8s.io/kustomize/api/provenance.buildDate=2022-08-02T16:35:54Z "`,
			wantMajorVersion: "4",
			wantFullVersion:  "v4.5.7",
		},
		{
			name:             "TiDB 7.5.0 ldflags",
			mainModule:       "github.com/pingcap/tidb",
			ldflags:          `build	-ldflags="-X \"github.com/pingcap/tidb/pkg/parser/mysql.TiDBReleaseVersion=v7.5.0\" -X \"github.com/pingcap/tidb/pkg/util/versioninfo.TiDBBuildTS=2023-11-24 08:51:04\" -X \"github.com/pingcap/tidb/pkg/util/versioninfo.TiDBGitHash=069631e2ecfedc000ffb92c67207bea81380f020\" -X \"github.com/pingcap/tidb/pkg/util/versioninfo.TiDBGitBranch=heads/refs/tags/v7.5.0\" -X \"github.com/pingcap/tidb/pkg/util/versioninfo.TiDBEdition=Community\" "`,
			wantMajorVersion: "7",
			wantFullVersion:  "v7.5.0",
		},
		{
			name:             "TiDB 6.1.7 ldflags",
			mainModule:       "github.com/pingcap/tidb",
			ldflags:          `build	-ldflags="-X \"github.com/pingcap/tidb/parser/mysql.TiDBReleaseVersion=v6.1.7\" -X \"github.com/pingcap/tidb/util/versioninfo.TiDBBuildTS=2023-07-04 12:06:03\" -X \"github.com/pingcap/tidb/util/versioninfo.TiDBGitHash=613ecc5f731b2843e1d53a43915e2cd8da795936\" -X \"github.com/pingcap/tidb/util/versioninfo.TiDBGitBranch=heads/refs/tags/v6.1.7\" -X \"github.com/pingcap/tidb/util/versioninfo.TiDBEdition=Community\" "`,
			wantMajorVersion: "6",
			wantFullVersion:  "v6.1.7",
		},
		{
			name:             "logstash-exporter",
			ldflags:          `build	-ldflags="-w -s     -X github.com/kuskoman/logstash-exporter/config.Version=v1.7.0     -X github.com/kuskoman/logstash-exporter/config.GitCommit=db696dbcfe5a91d288d5ad44ce8ccbea97e65978     -X github.com/kuskoman/logstash-exporter/config.BuildDate=2024-07-17T08:12:17Z"`,
			wantMajorVersion: "1",
			wantFullVersion:  "v1.7.0",
		},
		//////////////////////////////////////////////////////////////////
		// negative cases
		{
			name:       "hugo ldflags",
			mainModule: "github.com/gohugoio/hugo",
			ldflags:    `	build	-ldflags="-s -w -X github.com/gohugoio/hugo/common/hugo.vendorInfo=gohugoio"`,
		},
		{
			name:       "ghostunnel ldflags",
			mainModule: "github.com/ghostunnel/ghostunnel",
			ldflags:    `	build	-ldflags="-X main.version=77d9aaa"`,
		},
		{
			name:       "opa ldflags",
			mainModule: "github.com/open-policy-agent/opa",
			ldflags:    `build	-ldflags=" -X github.com/open-policy-agent/opa/version.Hostname=9549178459bc"`,
		},
		///////////////////////////////////////////////////////////////////
		// trickier cases
		{
			name:             "macvlan plugin for cri-o ldflags",
			mainModule:       "github.com/containernetworking/plugins",
			ldflags:          `	build	-ldflags="-extldflags -static -X github.com/containernetworking/plugins/pkg/utils/buildversion.BuildVersion=v1.2.0"`,
			wantMajorVersion: "1",
			wantFullVersion:  "v1.2.0",
		},
		{
			name:             "coder ldflags",
			mainModule:       "github.com/coder/coder",
			ldflags:          `	build	-ldflags="-s -w -X 'github.com/coder/coder/buildinfo.tag=0.23.4'"`,
			wantMajorVersion: "0",
			wantFullVersion:  "v0.23.4",
		},
		{
			name:             "hypothetical multiple versions in ldflags",
			mainModule:       "github.com/foo/baz",
			ldflags:          `	build	-ldflags="-extldflags -static -X github.com/foo/bar/buildversion.BuildVersion=v1.2.0 -X github.com/foo/baz/buildversion.BuildVersion=v2.4.5"`,
			wantMajorVersion: "2",
			wantFullVersion:  "v2.4.5",
		},
		{
			name:             "pre-release version with dot-separated identifiers",
			mainModule:       "github.com/foo/bar",
			ldflags:          `	build	-ldflags="-s -w -X 'github.com/foo/bar/version.gitVersion=v1.28.0-rc.1' -X github.com/foo/bar/version.gitCommit=abc123"`,
			wantMajorVersion: "1",
			wantFullVersion:  "v1.28.0-rc.1",
		},
		{
			name:             "pre-release version with multiple dot-separated identifiers",
			mainModule:       "github.com/foo/bar",
			ldflags:          `	build	-ldflags="-X main.version=2.0.0-beta.2.1"`,
			wantMajorVersion: "2",
			wantFullVersion:  "v2.0.0-beta.2.1",
		},
		{
			name:             "version on root package of main module",
			mainModule:       "github.com/docker/cli",
			ldflags:          `-X "github.com/docker/cli.Version=29.9.3"`,
			wantMajorVersion: "29",
			wantFullVersion:  "v29.9.3",
		},
		{
			name:             "main module with regex metacharacters",
			mainModule:       "github.com/foo/c++",
			ldflags:          `-X github.com/foo/c++/version.Version=1.2.3`,
			wantMajorVersion: "1",
			wantFullVersion:  "v1.2.3",
		},
		{
			name:       "dot in main module does not match arbitrary character",
			mainModule: "github.com/foo/bar",
			ldflags:    `-X githubXcom/foo/bar/version.Version=1.2.3`,
		},
		{
			name:       "does not match main suffix of another identifier",
			mainModule: "github.com/foo/bar",
			ldflags:    `-X github.com/other/domain.Version=1.2.3`,
		},
		{
			name:       "does not match module prefix of differently named repo",
			mainModule: "github.com/foo/bar",
			ldflags:    `-X github.com/foo/bar-extra/version.Version=1.2.3`,
		},
		///////////////////////////////////////////////////////////////////
		// don't know how to handle these... yet
		//{
		//	// package name: pkgName: "github.com/krakendio/krakend-ce/v2",
		//	name:             "krakenD ldflags",
		//	ldflags:          `	build	-ldflags="-X github.com/luraproject/lura/v2/core.KrakendVersion=2.3.2 -X github.com/luraproject/lura/v2/core.GoVersion=1.20.4 -X github.com/luraproject/lura/v2/core.GlibcVersion=GLIBC-2.31_(debian-11) "`,
		//	wantMajorVersion: "2.3.2",
		//	wantFullVersion:  "v2.3.2",
		//},
		//{
		//	// package name: pkgName: "github.com/krakendio/krakend-ce/v2",
		//	name:             "krakenD ldflags -- answer embedded in the middle",
		//	ldflags:          `	build	-ldflags=" -X github.com/luraproject/lura/v2/core.GoVersion=1.20.4 -X github.com/luraproject/lura/v2/core.KrakendVersion=2.3.2 -X github.com/luraproject/lura/v2/core.GlibcVersion=GLIBC-2.31_(debian-11) "`,
		//	wantMajorVersion: "2.3.2",
		//	wantFullVersion:  "v2.3.2",
		//},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			gotMajorVersion, gotFullVersion := extractVersionFromLDFlags(tt.ldflags, tt.mainModule)
			assert.Equal(t, tt.wantMajorVersion, gotMajorVersion, "unexpected major version")
			assert.Equal(t, tt.wantFullVersion, gotFullVersion, "unexpected full version")
		})
	}
}

func Test_inferMainModulePathFromLDFlags(t *testing.T) {
	tests := []struct {
		name    string
		pkgPath string
		ldflags string
		deps    []*debug.Module
		want    string
	}{
		{
			name:    "docker cli sibling package",
			pkgPath: "github.com/docker/cli/cmd/docker",
			ldflags: `-X "github.com/docker/cli/cli/version.GitCommit=5457199" -X "github.com/docker/cli/cli/version.Version=29.9.3"`,
			want:    "github.com/docker/cli",
		},
		{
			name:    "skips intermediate cmd directory to resolve module root",
			pkgPath: "github.com/org/repo/cmd/tool",
			ldflags: `-X github.com/org/repo/cmd/shared.Version=1.2.3`,
			want:    "github.com/org/repo",
		},
		{
			name:    "preserves repository literally named cmd",
			pkgPath: "github.com/org/cmd/sub/tool",
			ldflags: `-X github.com/org/cmd/version.Version=1.2.3`,
			want:    "github.com/org/cmd",
		},
		{
			name:    "skips intermediate internal directory",
			pkgPath: "github.com/org/repo/internal/cmd/tool",
			ldflags: `-X github.com/org/repo/internal/version.Version=1.2.3`,
			want:    "github.com/org/repo",
		},
		{
			name:    "skips nested path under internal directory",
			pkgPath: "github.com/org/repo/internal/app/cmd/tool",
			ldflags: `-X github.com/org/repo/internal/app/version.Version=1.2.3`,
			want:    "github.com/org/repo",
		},
		{
			name:    "preserves repository literally named internal",
			pkgPath: "github.com/org/internal/cmd/tool",
			ldflags: `-X github.com/org/internal/version.Version=1.2.3`,
			want:    "github.com/org/internal",
		},
		{
			name:    "root package version variable on enclosing module",
			pkgPath: "github.com/org/repo/cmd/tool",
			ldflags: `-X github.com/org/repo.Version=1.2.3`,
			want:    "github.com/org/repo",
		},
		{
			name:    "dev.azure.com _git sibling package",
			pkgPath: "dev.azure.com/org/proj/_git/repoA/cmd/tool",
			ldflags: `-X dev.azure.com/org/proj/_git/repoA/version.Version=1.2.3`,
			want:    "dev.azure.com/org/proj/_git/repoA",
		},
		{
			name:    "dev.azure.com _git does not cross repository boundary",
			pkgPath: "dev.azure.com/org/proj/_git/repoA/cmd/tool",
			ldflags: `-X dev.azure.com/org/proj/_git/repoB/version.Version=1.2.3`,
			want:    "dev.azure.com/org/proj/_git/repoA/cmd/tool",
		},
		{
			name:    "vendored binary resolves within vendored module",
			pkgPath: "github.com/org/repo/vendor/github.com/dep/tool/cmd/tool",
			ldflags: `-X github.com/org/repo/vendor/github.com/dep/tool/version.Version=3.0.0`,
			want:    "github.com/org/repo/vendor/github.com/dep/tool",
		},
		{
			name:    "vendored binary does not stop at bare host or cross vendored repo boundary",
			pkgPath: "github.com/org/repo/vendor/github.com/dep/tool/cmd/tool",
			ldflags: `-X github.com/org/repo/vendor/github.com/other/pkg/version.Version=3.0.0`,
			want:    "github.com/org/repo/vendor/github.com/dep/tool/cmd/tool",
		},
		{
			name:    "vendored binary does not cross vendored org boundary",
			pkgPath: "github.com/org/repo/vendor/github.com/dep/tool/cmd/tool",
			ldflags: `-X github.com/org/repo/vendor/github.com/dep/other/version.Version=3.0.0`,
			want:    "github.com/org/repo/vendor/github.com/dep/tool/cmd/tool",
		},
		{
			name:    "vendored binary does not escape into enclosing repository",
			pkgPath: "github.com/org/repo/vendor/github.com/dep/tool/cmd/tool",
			ldflags: `-X github.com/org/repo/version.Version=9.9.9`,
			want:    "github.com/org/repo/vendor/github.com/dep/tool/cmd/tool",
		},
		{
			name:    "preserves repository literally named vendor",
			pkgPath: "github.com/org/vendor/cmd/tool",
			ldflags: `-X github.com/org/vendor/version.Version=1.2.3`,
			want:    "github.com/org/vendor",
		},
		{
			name:    "rejects relative dot path",
			pkgPath: "./cmd/tool",
			ldflags: `-X ./cmd/shared.Version=1.2.3`,
			want:    "./cmd/tool",
		},
		{
			name:    "rejects relative parent path",
			pkgPath: "../repo/cmd/tool",
			ldflags: `-X ../repo/version.Version=1.2.3`,
			want:    "../repo/cmd/tool",
		},
		{
			name:    "rejects dot-prefixed host segment",
			pkgPath: ".hidden/repo/cmd/tool",
			ldflags: `-X .hidden/repo/version.Version=1.2.3`,
			want:    ".hidden/repo/cmd/tool",
		},
		{
			name:    "rejects trailing host dot",
			pkgPath: "example.com./repo/cmd/tool",
			ldflags: `-X example.com./repo/version.Version=1.2.3`,
			want:    "example.com./repo/cmd/tool",
		},
		{
			name:    "rejects consecutive host dots",
			pkgPath: "a..b/repo/cmd/tool",
			ldflags: `-X a..b/repo/version.Version=1.2.3`,
			want:    "a..b/repo/cmd/tool",
		},
		{
			name:    "rejects interior parent traversal segment",
			pkgPath: "github.com/org/../repo/cmd/tool",
			ldflags: `-X github.com/org/../repo/version.Version=1.2.3`,
			want:    "github.com/org/../repo/cmd/tool",
		},
		{
			name:    "rejects segment with whitespace delimiter",
			pkgPath: "github.com/org/repo/foo bar/cmd/tool",
			ldflags: `-X github.com/org/repo/version.Version=1.2.3`,
			want:    "github.com/org/repo/foo bar/cmd/tool",
		},
		{
			name:    "keeps pkgPath when ldflags directly targets pkgPath",
			pkgPath: "github.com/docker/cli/cmd/docker",
			ldflags: `-X github.com/docker/cli/cmd/docker.Version=29.9.3`,
			want:    "github.com/docker/cli/cmd/docker",
		},
		{
			name:    "does not collide with replaced dependency module path",
			pkgPath: "github.com/docker/cli/cmd/docker",
			ldflags: `-X "github.com/docker/cli/cli/version.Version=29.9.3"`,
			deps: []*debug.Module{{
				Path:    "github.com/old/cli",
				Version: "v28.0.0",
				Replace: &debug.Module{Path: "github.com/docker/cli", Version: "v28.0.0"},
			}},
			want: "github.com/docker/cli/cmd/docker",
		},
		{
			name:    "does not walk past deeper major-version dependency boundary",
			pkgPath: "github.com/org/repo/v2/cmd/tool",
			ldflags: `-X github.com/org/repo/v2/pkg/version.Version=2.1.0`,
			deps:    []*debug.Module{{Path: "github.com/org/repo/v2", Version: "v2.1.0"}},
			want:    "github.com/org/repo/v2/cmd/tool",
		},
		{
			name:    "does not walk past deeper monorepo submodule dependency boundary",
			pkgPath: "github.com/org/monorepo/services/auth/cmd/auth",
			ldflags: `-X github.com/org/monorepo/services/auth/version.Version=2.0.0`,
			deps:    []*debug.Module{{Path: "github.com/org/monorepo/services/auth", Version: "v2.0.0"}},
			want:    "github.com/org/monorepo/services/auth/cmd/auth",
		},
		{
			name:    "does not infer intermediate directory from sibling dependency ldflags",
			pkgPath: "github.com/org/monorepo/services/auth/cmd/auth",
			ldflags: `-X github.com/org/monorepo/services/billing/version.Version=3.0.0`,
			deps:    []*debug.Module{{Path: "github.com/org/monorepo/services/billing", Version: "v3.0.0"}},
			want:    "github.com/org/monorepo/services/auth/cmd/auth",
		},
		{
			name:    "does not walk above enclosing dependency boundary to match outer ldflags",
			pkgPath: "github.com/org/monorepo/services/auth/cmd/auth",
			ldflags: `-X github.com/org/monorepo/version.Version=1.0.0`,
			deps:    []*debug.Module{{Path: "github.com/org/monorepo/services/auth", Version: "v2.0.0"}},
			want:    "github.com/org/monorepo/services/auth/cmd/auth",
		},
		{
			name:    "tightest enclosing submodule in monorepo",
			pkgPath: "github.com/org/monorepo/services/auth/cmd/auth",
			ldflags: `-X github.com/org/monorepo/services/auth/version.Version=2.0.0`,
			want:    "github.com/org/monorepo/services/auth",
		},
		{
			name:    "major version module path",
			pkgPath: "github.com/org/repo/v2/cmd/tool",
			ldflags: `-X github.com/org/repo/v2/pkg/version.Version=2.1.0`,
			want:    "github.com/org/repo/v2",
		},
		{
			name:    "vanity domain sibling package",
			pkgPath: "k8s.io/kubernetes/cmd/kubectl",
			ldflags: `-X 'k8s.io/kubernetes/pkg/version.gitVersion=v1.31.0'`,
			want:    "k8s.io/kubernetes",
		},
		{
			name:    "vanity domain does not cross module boundary",
			pkgPath: "k8s.io/kubectl/cmd/kubectl",
			ldflags: `-X 'k8s.io/client-go/pkg/version.gitVersion=v1.31.0'`,
			want:    "k8s.io/kubectl/cmd/kubectl",
		},
		{
			name:    "golang.org/x sibling package",
			pkgPath: "golang.org/x/tools/cmd/gopls",
			ldflags: `-X golang.org/x/tools/internal/version.Version=0.16.0`,
			want:    "golang.org/x/tools",
		},
		{
			name:    "golang.org/x does not cross subrepo boundary",
			pkgPath: "golang.org/x/tools/cmd/gopls",
			ldflags: `-X golang.org/x/net/version.Version=0.16.0`,
			want:    "golang.org/x/tools/cmd/gopls",
		},
		{
			name:    "gopkg.in two-segment module",
			pkgPath: "gopkg.in/yaml.v3/cmd/tool",
			ldflags: `-X gopkg.in/yaml.v3/internal.Version=3.0.1`,
			want:    "gopkg.in/yaml.v3",
		},
		{
			name:    "gopkg.in three-segment user namespace does not cross repo boundary",
			pkgPath: "gopkg.in/user/pkg.v2/cmd/tool",
			ldflags: `-X gopkg.in/user/other.v2/version.Version=2.0.0`,
			want:    "gopkg.in/user/pkg.v2/cmd/tool",
		},
		{
			name:    "github.com does not cross repository boundary",
			pkgPath: "github.com/foo/baz/cmd/baz",
			ldflags: `-X github.com/foo/bar/version.Version=1.2.0`,
			want:    "github.com/foo/baz/cmd/baz",
		},
		{
			name:    "keeps pkgPath when main.Version already matches",
			pkgPath: "github.com/docker/cli/cmd/docker",
			ldflags: `-X main.Version=29.9.3`,
			want:    "github.com/docker/cli/cmd/docker",
		},
		{
			name:    "keeps pkgPath when only non-version ldflags are present",
			pkgPath: "github.com/docker/cli/cmd/docker",
			ldflags: `-X "github.com/docker/cli/cli/version.GitCommit=5457199"`,
			want:    "github.com/docker/cli/cmd/docker",
		},
		{
			name:    "does not collide with existing dependency module path",
			pkgPath: "github.com/docker/cli/cmd/docker",
			ldflags: `-X "github.com/docker/cli/cli/version.Version=29.9.3"`,
			deps:    []*debug.Module{{Path: "github.com/docker/cli", Version: "v28.0.0"}},
			want:    "github.com/docker/cli/cmd/docker",
		},
		{
			name:    "non-domain command-line-arguments path unchanged",
			pkgPath: "command-line-arguments",
			ldflags: `-X github.com/foo/bar/version.Version=1.2.3`,
			want:    "command-line-arguments",
		},
		{
			name:    "empty ldflags unchanged",
			pkgPath: "github.com/docker/cli/cmd/docker",
			ldflags: "",
			want:    "github.com/docker/cli/cmd/docker",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var settings []debug.BuildSetting
			if tt.ldflags != "" {
				settings = append(settings, debug.BuildSetting{Key: "-ldflags", Value: tt.ldflags})
			}
			got := inferMainModulePathFromLDFlags(tt.pkgPath, settings, tt.deps)
			assert.Equal(t, tt.want, got)
		})
	}
}

func Test_inferMainModulePathFromLDFlags_deepPath(t *testing.T) {
	deepPath := "github.com/org/repo/" + strings.Repeat("a/", 500) + "tool"
	largeLDFlags := strings.Repeat("-X github.com/other/pkg.Commit=abc123 ", 2000) + `-X github.com/org/repo/version.Version=1.2.3`
	settings := []debug.BuildSetting{{Key: "-ldflags", Value: largeLDFlags}}

	got := inferMainModulePathFromLDFlags(deepPath, settings, nil)
	assert.Equal(t, "github.com/org/repo", got)
}

func Test_extractVersionFromContents(t *testing.T) {
	tests := []struct {
		name     string
		contents io.Reader
		want     string
	}{
		{
			name:     "empty string on error",
			contents: &alwaysErrorReader{},
			want:     "",
		},
		{
			name:     "empty string on empty reader",
			contents: bytes.NewReader([]byte{}),
			want:     "",
		},
		{
			name:     "null-byte delimited semver",
			contents: strings.NewReader("\x001.2.3\x00"),
			want:     "1.2.3",
		},
		{
			name:     "null-byte delimited semver with v prefix",
			contents: strings.NewReader("\x00v1.2.3\x00"),
			want:     "v1.2.3",
		},
		{
			// 01a0bfc8: 0e74 5a3b 0000 a04c 7631 2e39 2e35 0000  .tZ;...Lv1.9.5.. from nginx-ingress-controller
			// at /nginx-ingress-controller in registry.k8s.io/ingress-nginx/controller:v1.9.5
			// digest: sha256:b3aba22b1da80e7acfc52b115cae1d4c687172cbf2b742d5b502419c25ff340e
			// TODO: eventually use something for managing snippets, similar to what's used with binary classifier tests
			name:     "null byte, then random byte, then L then semver",
			contents: strings.NewReader("\x0e\x74\x5a\x3b\x00\x00\xa0\x4cv1.9.5\x00\x00"),
			want:     "v1.9.5",
		},
		{
			// 06168a34: f98f b0be 332e 312e 3200 0000 636f 6d74  ....3.1.2...comt from /usr/local/bin/traefik
			// in traefik:v3.1.2@sha256:3f92eba47bd4bfda91d47b72d16fef2d7ae15db61a92b2057cf0cb389f8938f6
			// TODO: eventually use something for managing snippets, similar to what's used with binary classifier tests
			name:     "parse traefik version",
			contents: strings.NewReader("\xf9\x8f\xb0\xbe\x33\x2e\x31\x2e\x32\x00\x00\x00\x63\x6f\x6d\x74"),
			want:     "3.1.2",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := extractVersionFromContents(tt.contents)
			assert.Equal(t, tt.want, got)
		})
	}
}

type alwaysErrorReader struct{}

func (alwaysErrorReader) Read(_ []byte) (int, error) {
	return 0, errors.New("read from always error reader")
}

func Test_buildGoPkgInfo_symbolScope(t *testing.T) {
	location := file.NewLocationFromCoordinates(file.NewCoordinates("/a-path", "layer-id"))

	// the symbols a binary would carry once scanFile has extracted them: one main-package symbol, two
	// dependency symbols from distinct packages within the same module (so the per-package keying of the
	// emitted map is visible), and one standard-library symbol. For the "none" scope scanFile never runs,
	// so the build info carries no symbols at all.
	populatedSymbols := []binarySymbol{
		{packagePath: "main", name: "main.main"},
		{packagePath: "github.com/foo/bar", name: "github.com/foo/bar.Parse"},
		{packagePath: "github.com/foo/bar/baz", name: "github.com/foo/bar/baz.Helper"},
		{packagePath: "net/http", name: "net/http.(*Client).Do"},
	}

	tests := []struct {
		name           string
		scope          cataloging.SymbolScope
		modules        []string
		extraDeps      []*debug.Module
		symbols        []binarySymbol
		wantMainSyms   map[string][]string
		wantDepSyms    map[string][]string
		wantExtraSyms  []map[string][]string
		wantStdlibSyms map[string][]string
	}{
		{
			name:    "none captures nothing",
			scope:   cataloging.SymbolScopeNone,
			symbols: nil,
		},
		{
			name:           "stdlib captures only the stdlib package",
			scope:          cataloging.SymbolScopeStdlib,
			symbols:        populatedSymbols,
			wantStdlibSyms: map[string][]string{"net/http": {"(*Client).Do"}},
		},
		{
			name:         "all captures module and stdlib packages",
			scope:        cataloging.SymbolScopeAll,
			symbols:      populatedSymbols,
			wantMainSyms: map[string][]string{"main": {"main"}},
			wantDepSyms: map[string][]string{
				"github.com/foo/bar":     {"Parse"},
				"github.com/foo/bar/baz": {"Helper"},
			},
			wantStdlibSyms: map[string][]string{"net/http": {"(*Client).Do"}},
		},
		{
			// golang.org/x/net is reached through a vendored import path here, which must still be
			// attributed to (and selected by) the module that owns it
			name:      "extended-stdlib captures golang.org/x modules and stdlib only",
			scope:     cataloging.SymbolScopeExtendedStdlib,
			extraDeps: extendedDeps,
			symbols:   slices.Concat(populatedSymbols, extendedSymbols),
			wantExtraSyms: []map[string][]string{
				{"golang.org/x/net/http2": {"NewClientConn"}},
				nil,
			},
			wantStdlibSyms: map[string][]string{"net/http": {"(*Client).Do"}},
		},
		{
			name:      "module patterns widen extended-stdlib",
			scope:     cataloging.SymbolScopeExtendedStdlib,
			modules:   []string{"github.com/klauspost/**"},
			extraDeps: extendedDeps,
			symbols:   slices.Concat(populatedSymbols, extendedSymbols),
			wantExtraSyms: []map[string][]string{
				{"golang.org/x/net/http2": {"NewClientConn"}},
				{"github.com/klauspost/compress/zstd": {"NewReader"}},
			},
			wantStdlibSyms: map[string][]string{"net/http": {"(*Client).Do"}},
		},
		{
			name:      "module patterns can select the main module",
			scope:     cataloging.SymbolScopeStdlib,
			modules:   []string{"github.com/anchore/**"},
			extraDeps: extendedDeps,
			symbols:   slices.Concat(populatedSymbols, extendedSymbols),
			// the main package is keyed by the "main" import path the linker assigns, not its real path
			wantMainSyms:   map[string][]string{"main": {"main"}},
			wantExtraSyms:  []map[string][]string{nil, nil},
			wantStdlibSyms: map[string][]string{"net/http": {"(*Client).Do"}},
		},
		{
			name:      "module patterns are inert under the none scope",
			scope:     cataloging.SymbolScopeNone,
			modules:   []string{"github.com/**", "golang.org/x/**"},
			extraDeps: extendedDeps,
			// scanFile never runs under "none", so the build info carries no symbols to begin with
			symbols:       nil,
			wantExtraSyms: []map[string][]string{nil, nil},
		},
		{
			// all short-circuits ahead of the pattern walk, so a narrow module pattern list cannot subtract
			// from it. this is also the guard on that short-circuit still existing.
			name:         "module patterns cannot narrow the all scope",
			scope:        cataloging.SymbolScopeAll,
			modules:      []string{"golang.org/x/**"},
			extraDeps:    extendedDeps,
			symbols:      slices.Concat(populatedSymbols, extendedSymbols),
			wantMainSyms: map[string][]string{"main": {"main"}},
			wantDepSyms: map[string][]string{
				"github.com/foo/bar":     {"Parse"},
				"github.com/foo/bar/baz": {"Helper"},
			},
			wantExtraSyms: []map[string][]string{
				{"golang.org/x/net/http2": {"NewClientConn"}},
				{"github.com/klauspost/compress/zstd": {"NewReader"}},
			},
			wantStdlibSyms: map[string][]string{"net/http": {"(*Client).Do"}},
		},
		{
			// a module pattern that restates what the preset already covers must not duplicate or drop anything:
			// selection is a per-module boolean, so overlap is idempotent
			name:      "a module pattern overlapping the preset changes nothing",
			scope:     cataloging.SymbolScopeExtendedStdlib,
			modules:   []string{"golang.org/x/**"},
			extraDeps: extendedDeps,
			symbols:   slices.Concat(populatedSymbols, extendedSymbols),
			wantExtraSyms: []map[string][]string{
				{"golang.org/x/net/http2": {"NewClientConn"}},
				nil,
			},
			wantStdlibSyms: map[string][]string{"net/http": {"(*Client).Do"}},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			mod := &extendedBuildInfo{
				BuildInfo: &debug.BuildInfo{
					GoVersion: "go1.22.0",
					Main:      debug.Module{Path: "github.com/anchore/syft", Version: "v1.0.0"},
					Deps:      append([]*debug.Module{{Path: "github.com/foo/bar", Version: "v1.2.3"}}, tt.extraDeps...),
				},
				arch:    "amd64",
				symbols: tt.symbols,
			}

			c := newGoBinaryCataloger(CatalogerConfig{CaptureSymbols: tt.scope, CaptureSymbolsModules: tt.modules})
			reader, err := unionreader.GetUnionReader(io.NopCloser(strings.NewReader("")))
			require.NoError(t, err)

			mainPkg, pkgs := c.buildGoPkgInfo(context.Background(), fileresolver.Empty{}, location, mod, mod.arch, reader)
			require.NotNil(t, mainPkg)
			require.Len(t, pkgs, 1+len(tt.extraDeps))

			assert.Equal(t, tt.wantMainSyms, mainPkg.Metadata.(pkg.GolangBinaryBuildinfoEntry).Symbols, "main module symbols")
			assert.Equal(t, tt.wantDepSyms, pkgs[0].Metadata.(pkg.GolangBinaryBuildinfoEntry).Symbols, "dependency symbols")
			for i, want := range tt.wantExtraSyms {
				assert.Equal(t, want, pkgs[1+i].Metadata.(pkg.GolangBinaryBuildinfoEntry).Symbols, "symbols for %s", pkgs[1+i].Name)
			}
			assert.Equal(t, tt.wantStdlibSyms, c.stdlibSymbolsFor(location.Coordinates), "recorded stdlib symbols")

			// a module selected by nothing must carry no symbols key at all: assert on the serialized form,
			// since an empty (non-nil) map would still emit "symbols":{} despite the omitempty tag
			for _, p := range append([]pkg.Package{*mainPkg}, pkgs...) {
				encoded, err := json.Marshal(p.Metadata)
				require.NoError(t, err)
				if p.Metadata.(pkg.GolangBinaryBuildinfoEntry).Symbols == nil {
					assert.NotContains(t, string(encoded), `"symbols"`, "expected no symbols key for %s", p.Name)
				}
			}
		})
	}
}

var (
	extendedDeps = []*debug.Module{
		{Path: "golang.org/x/net", Version: "v0.30.0"},
		{Path: "github.com/klauspost/compress", Version: "v1.17.0"},
	}

	extendedSymbols = []binarySymbol{
		{packagePath: "vendor/golang.org/x/net/http2", name: "vendor/golang.org/x/net/http2.NewClientConn"},
		{packagePath: "github.com/klauspost/compress/zstd", name: "github.com/klauspost/compress/zstd.NewReader"},
	}
)

// Test_recordStdlibSymbols_merge covers the merge path where the same binary location records stdlib
// symbols more than once. This happens in production for universal/fat Mach-O binaries: scanFile yields
// one build info per architecture and each is recorded under the same location coordinates.
func Test_recordStdlibSymbols_merge(t *testing.T) {
	coord := file.NewCoordinates("/a-path", "layer-id")
	c := newGoBinaryCataloger(CatalogerConfig{})

	c.recordStdlibSymbols(coord, map[string][]string{
		"net/http": {"(*Client).Do", "Get"},
		"net/url":  {"Parse"},
	})
	// a second architecture: overlapping names (must dedup), a new name for an existing package, and a new package
	c.recordStdlibSymbols(coord, map[string][]string{
		"net/http": {"Get", "Post"},
		"os":       {"Open"},
	})

	assert.Equal(t, map[string][]string{
		"net/http": {"(*Client).Do", "Get", "Post"},
		"net/url":  {"Parse"},
		"os":       {"Open"},
	}, c.stdlibSymbolsFor(coord))
}

// Test_stdlibSymbolsFor_isolation asserts the returned map is a deep copy: mutating it (or its slices)
// must not corrupt the cataloger's guarded internal state.
func Test_stdlibSymbolsFor_isolation(t *testing.T) {
	coord := file.NewCoordinates("/a-path", "layer-id")
	c := newGoBinaryCataloger(CatalogerConfig{})
	c.recordStdlibSymbols(coord, map[string][]string{"net/http": {"Get"}})

	got := c.stdlibSymbolsFor(coord)
	got["net/http"] = append(got["net/http"], "MUTATED")
	got["net/url"] = []string{"Parse"}

	assert.Equal(t, map[string][]string{"net/http": {"Get"}}, c.stdlibSymbolsFor(coord), "internal state must be unaffected by caller mutation")
}
