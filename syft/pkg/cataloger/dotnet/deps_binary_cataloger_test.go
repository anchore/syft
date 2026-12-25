package dotnet

import (
	"encoding/json"
	"os"
	"testing"

	"github.com/scylladb/go-set/strset"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/anchore/syft/syft/file"
	"github.com/anchore/syft/syft/pkg"
)

func Test_packagesFromLogicalDepsJSON_skipsReferenceAssemblies(t *testing.T) {
	mkPkg := func(name, version, libType, sha, path string) logicalDepsJSONPackage {
		nv := name + "/" + version
		return logicalDepsJSONPackage{
			NameVersion: nv,
			Library:     &depsLibrary{Type: libType, Sha512: sha, Path: path},
			Targets: []depsTarget{
				{Runtime: map[string]map[string]string{"lib/" + name + ".dll": {}}},
			},
			RuntimePathsByRelativeDLLPath:  map[string]string{name + ".dll": "lib/" + name + ".dll"},
			ResourcePathsByRelativeDLLPath: map[string]string{},
			CompilePathsByRelativeDLLPath:  map[string]string{},
			NativePaths:                    strset.New(),
		}
	}

	realPkg := mkPkg("Real", "1.0.0", "package", "abc", "real/1.0.0")
	phantom := mkPkg("Phantom", "2.0.0", "referenceassembly", "", "")
	keptRef := mkPkg("KeptRef", "3.0.0", "referenceassembly", "xyz", "p")

	doc := logicalDepsJSON{
		Location: file.NewLocation("/app/Test.deps.json"),
		PackagesByNameVersion: map[string]logicalDepsJSONPackage{
			realPkg.NameVersion: realPkg,
			phantom.NameVersion: phantom,
			keptRef.NameVersion: keptRef,
		},
		PackageNameVersions: strset.New(realPkg.NameVersion, phantom.NameVersion, keptRef.NameVersion),
	}

	cfg := DefaultCatalogerConfig().
		WithDepPackagesMustClaimDLL(false).
		WithDepPackagesMustHaveDLL(false)

	_, pkgs, _ := packagesFromLogicalDepsJSON(doc, cfg)

	names := make(map[string]string)
	for _, p := range pkgs {
		names[p.Name] = p.Version
	}

	assert.Equal(t, "1.0.0", names["Real"])
	assert.Equal(t, "3.0.0", names["KeptRef"], "ref-asm w/ sha kept")
	assert.NotContains(t, names, "Phantom", "ref-asm w/o evidence skipped")

	for _, p := range pkgs {
		assert.Equal(t, pkg.DotnetPkg, p.Type)
	}
}

func Test_packagesFromLogicalDepsJSON_fixture_referenceassembly(t *testing.T) {
	const fixturePath = "testdata/deps-with-referenceassembly/MyApp.deps.json"

	raw, err := os.ReadFile(fixturePath)
	require.NoError(t, err)

	var deps depsJSON
	require.NoError(t, json.Unmarshal(raw, &deps))
	deps.Location = file.NewLocation("/app/MyApp.deps.json")

	doc := getLogicalDepsJSON(deps, nil)
	doc.Location = deps.Location

	cfg := DefaultCatalogerConfig().
		WithDepPackagesMustClaimDLL(false).
		WithDepPackagesMustHaveDLL(false)

	_, pkgs, _ := packagesFromLogicalDepsJSON(doc, cfg)

	names := make(map[string]string)
	for _, p := range pkgs {
		names[p.Name] = p.Version
	}

	assert.Equal(t, "13.0.3", names["Newtonsoft.Json"])
	assert.NotContains(t, names, "Microsoft.AspNetCore.DataProtection")
	assert.NotContains(t, names, "Microsoft.AspNetCore.DataProtection.Abstractions")

	for _, p := range pkgs {
		assert.NotEqual(t, "10.0.0.0", p.Version, "no 10.0.0.0 phantom")
	}
}

func Test_isParentOf(t *testing.T) {
	tests := []struct {
		parent, child string
		want          bool
	}{
		{"/app/App.deps.json", "/app/App.dll", true},
		{"/app/App.deps.json", "/app/runtimes/win/lib/net8.0/System.Management.dll", true},
		{"/App.deps.json", "/runtimes/win/lib/net8.0/System.Management.dll", true},
		{"/app/App.deps.json", "/other/App.dll", false},
		// a resolver without a base path gives paths relative to the scan root
		{"App.deps.json", "App.dll", true},
		{"App.deps.json", "runtimes/win/lib/net8.0/System.Management.dll", true},
		{"app/App.deps.json", "other/App.dll", false},
	}
	for _, tt := range tests {
		t.Run(tt.parent+" "+tt.child, func(t *testing.T) {
			assert.Equal(t, tt.want, isParentOf(tt.parent, tt.child))
		})
	}
}

func Test_runtimeTargets(t *testing.T) {
	deps := depsJSON{
		Location: file.NewLocation("/app/App.deps.json"),
		Targets: map[string]map[string]depsTarget{
			".NETCoreApp,Version=v10.0": {
				"App/1.0.0": {
					Dependencies: map[string]string{
						"System.Management":            "10.0.16",
						"SkiaSharp.NativeAssets.Linux": "4.159.0",
					},
					Runtime: map[string]map[string]string{"App.dll": {}},
				},
				"System.Management/10.0.16": {
					Runtime: map[string]map[string]string{"lib/net10.0/System.Management.dll": {}},
					RuntimeTargets: map[string]map[string]string{
						"runtimes/win/lib/net10.0/System.Management.dll": {"rid": "win", "assetType": "runtime"},
					},
				},
				"SkiaSharp.NativeAssets.Linux/4.159.0": {
					RuntimeTargets: map[string]map[string]string{
						"runtimes/linux-x64/native/libSkiaSharp.so": {"rid": "linux-x64", "assetType": "native"},
					},
				},
			},
		},
		Libraries: map[string]depsLibrary{
			"App/1.0.0":                            {Type: "project"},
			"System.Management/10.0.16":            {Type: "package", Sha512: "sha512-a", Path: "system.management/10.0.16"},
			"SkiaSharp.NativeAssets.Linux/4.159.0": {Type: "package", Sha512: "sha512-b", Path: "skiasharp.nativeassets.linux/4.159.0"},
		},
	}
	doc := getLogicalDepsJSON(deps, nil)

	// a RID-specific DLL kept at its runtimes/<rid>/... path is evidence for its package
	pe := logicalPE{}
	pe.Location = file.NewLocation("/app/runtimes/win/lib/net10.0/System.Management.dll")
	require.True(t, attachAssociatedExecutables(&doc, pe))
	executables := doc.PackagesByNameVersion["System.Management/10.0.16"].Executables
	require.Len(t, executables, 1)
	assert.Equal(t, "runtimes/win/lib/net10.0/System.Management.dll", executables[0].TargetPath)

	// a package whose only assets are native runtimeTargets claims them, so the default config keeps it
	_, pkgs, _ := packagesFromLogicalDepsJSON(doc, DefaultCatalogerConfig())
	names := make(map[string]string)
	for _, p := range pkgs {
		names[p.Name] = p.Version
	}
	assert.Equal(t, "4.159.0", names["SkiaSharp.NativeAssets.Linux"])
	assert.Equal(t, "10.0.16", names["System.Management"])
}
