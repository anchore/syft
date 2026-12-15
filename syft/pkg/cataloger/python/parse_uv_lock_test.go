package python

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/anchore/syft/syft/artifact"
	"github.com/anchore/syft/syft/file"
	"github.com/anchore/syft/syft/pkg"
	"github.com/anchore/syft/syft/pkg/cataloger/internal/pkgtest"
)

func TestParseUvLock(t *testing.T) {
	fixture := "testdata/uv/simple-deps/uv.lock"

	locations := file.NewLocationSet(file.NewLocation(fixture))

	certifi := pkg.Package{
		Name:      "certifi",
		Version:   "2025.1.31",
		Locations: locations,
		PURL:      "pkg:pypi/certifi@2025.1.31",
		Language:  pkg.Python,
		Type:      pkg.PythonPkg,
		Metadata: pkg.PythonUvLockEntry{
			Digests: []file.Digest{
				{Algorithm: "sha256", Value: "3d5da6925056f6f18f119200434a4780a94263f10d1c21d032a6f6b2baa20651"},
				{Algorithm: "sha256", Value: "ca78db4565a652026a4db2bcdf68f2fb589ea80d0be70e03929ed730746b84fe"}}, Index: "https://pypi.org/simple",
		},
	}

	charsetNormalizer := pkg.Package{
		Name:      "charset-normalizer",
		Version:   "3.4.1",
		Locations: locations,
		PURL:      "pkg:pypi/charset-normalizer@3.4.1",
		Language:  pkg.Python,
		Type:      pkg.PythonPkg,
		Metadata: pkg.PythonUvLockEntry{
			Digests: []file.Digest{
				{Algorithm: "sha256", Value: "0924e81d3d5e70f8126529951dac65c1010cdf117bb75eb02dd12339b57749dd"},
				{Algorithm: "sha256", Value: "09b26ae6b1abf0d27570633b2b078a2a20419c99d66fb2823173d73f188ce601"},
				{Algorithm: "sha256", Value: "09b5e6733cbd160dcc09589227187e242a30a49ca5cefa5a7edd3f9d19ed53fd"},
				{Algorithm: "sha256", Value: "0f55e69f030f7163dffe9fd0752b32f070566451afe180f99dbeeb81f511ad8d"},
				{Algorithm: "sha256", Value: "22e14b5d70560b8dd51ec22863f370d1e595ac3d024cb8ad7d308b4cd95f8313"},
				{Algorithm: "sha256", Value: "234ac59ea147c59ee4da87a0c0f098e9c8d169f4dc2a159ef720f1a61bbe27cd"},
				{Algorithm: "sha256", Value: "2369eea1ee4a7610a860d88f268eb39b95cb588acd7235e02fd5a5601773d4fa"},
				{Algorithm: "sha256", Value: "237bdbe6159cff53b4f24f397d43c6336c6b0b42affbe857970cefbb620911c8"},
				{Algorithm: "sha256", Value: "28bf57629c75e810b6ae989f03c0828d64d6b26a5e205535585f96093e405ed1"},
				{Algorithm: "sha256", Value: "2967f74ad52c3b98de4c3b32e1a44e32975e008a9cd2a8cc8966d6a5218c5cb2"},
				{Algorithm: "sha256", Value: "2d074908e1aecee37a7635990b2c6d504cd4766c7bc9fc86d63f9c09af3fa11b"},
				{Algorithm: "sha256", Value: "44251f18cd68a75b56585dd00dae26183e102cd5e0f9f1466e6df5da2ed64ea3"},
				{Algorithm: "sha256", Value: "44ecbf16649486d4aebafeaa7ec4c9fed8b88101f4dd612dcaf65d5e815f837f"},
				{Algorithm: "sha256", Value: "4d86f7aff21ee58f26dcf5ae81a9addbd914115cdebcbb2217e4f0ed8982e146"},
				{Algorithm: "sha256", Value: "5777ee0881f9499ed0f71cc82cf873d9a0ca8af166dfa0af8ec4e675b7df48e6"},
				{Algorithm: "sha256", Value: "5df196eb874dae23dcfb968c83d4f8fdccb333330fe1fc278ac5ceeb101003a9"},
				{Algorithm: "sha256", Value: "6ff8a4a60c227ad87030d76e99cd1698345d4491638dfa6673027c48b3cd395f"},
				{Algorithm: "sha256", Value: "73d94b58ec7fecbc7366247d3b0b10a21681004153238750bb67bd9012414545"},
				{Algorithm: "sha256", Value: "804a4d582ba6e5b747c625bf1255e6b1507465494a40a2130978bda7b932c90b"},
				{Algorithm: "sha256", Value: "8417cb1f36cc0bc7eaba8ccb0e04d55f0ee52df06df3ad55259b9a323555fc8b"},
				{Algorithm: "sha256", Value: "8436c508b408b82d87dc5f62496973a1805cd46727c34440b0d29d8a2f50a6c9"},
				{Algorithm: "sha256", Value: "8bfa33f4f2672964266e940dd22a195989ba31669bd84629f05fab3ef4e2d125"},
				{Algorithm: "sha256", Value: "955f8851919303c92343d2f66165294848d57e9bba6cf6e3625485a70a038d11"},
				{Algorithm: "sha256", Value: "9b23ca7ef998bc739bf6ffc077c2116917eabcc901f88da1b9856b210ef63f35"},
				{Algorithm: "sha256", Value: "aabfa34badd18f1da5ec1bc2715cadc8dca465868a4e73a0173466b688f29dda"},
				{Algorithm: "sha256", Value: "b1ac5992a838106edb89654e0aebfc24f5848ae2547d22c2c3f66454daa11971"},
				{Algorithm: "sha256", Value: "bc2722592d8998c870fa4e290c2eec2c1569b87fe58618e67d38b4665dfa680d"},
				{Algorithm: "sha256", Value: "c30197aa96e8eed02200a83fba2657b4c3acd0f0aa4bdc9f6c1af8e8962e0757"},
				{Algorithm: "sha256", Value: "c4c3e6da02df6fa1410a7680bd3f63d4f710232d3139089536310d027950696a"},
				{Algorithm: "sha256", Value: "c75cb2a3e389853835e84a2d8fb2b81a10645b503eca9bcb98df6b5a43eb8886"},
				{Algorithm: "sha256", Value: "c96836c97b1238e9c9e3fe90844c947d5afbf4f4c92762679acfe19927d81d77"},
				{Algorithm: "sha256", Value: "d7f50a1f8c450f3925cb367d011448c39239bb3eb4117c36a6d354794de4ce76"},
				{Algorithm: "sha256", Value: "d98b1668f06378c6dbefec3b92299716b931cd4e6061f3c875a71ced1780ab85"},
				{Algorithm: "sha256", Value: "dad3e487649f498dd991eeb901125411559b22e8d7ab25d3aeb1af367df5efd7"},
				{Algorithm: "sha256", Value: "e358e64305fe12299a08e08978f51fc21fac060dcfcddd95453eabe5b93ed0e1"},
				{Algorithm: "sha256", Value: "eb8178fe3dba6450a3e024e95ac49ed3400e506fd4e9e5c32d30adda88cbd407"},
				{Algorithm: "sha256", Value: "eea6ee1db730b3483adf394ea72f808b6e18cf3cb6454b4d86e04fa8c4327a12"},
				{Algorithm: "sha256", Value: "f08ff5e948271dc7e18a35641d2f11a4cd8dfd5634f55228b691e62b37125eb3"},
				{Algorithm: "sha256", Value: "fa88b843d6e211393a37219e6a1c1df99d35e8fd90446f1118f4216e307e48cd"},
				{Algorithm: "sha256", Value: "fd4ec41f914fa74ad1b8304bbc634b3de73d2a0889bd32076342a573e0779e00"},
				{Algorithm: "sha256", Value: "ffc9202a29ab3920fa812879e95a9e78b2465fd10be7fcbd042899695d75e616"}}, Index: "https://pypi.org/simple",
		},
	}

	idna := pkg.Package{
		Name:      "idna",
		Version:   "3.10",
		Locations: locations,
		PURL:      "pkg:pypi/idna@3.10",
		Language:  pkg.Python,
		Type:      pkg.PythonPkg,
		Metadata: pkg.PythonUvLockEntry{
			Digests: []file.Digest{
				{Algorithm: "sha256", Value: "12f65c9b470abda6dc35cf8e63cc574b1c52b11df2c86030af0ac09b01b13ea9"},
				{Algorithm: "sha256", Value: "946d195a0d259cbba61165e88e65941f16e9b36ea6ddb97f00452bae8b1287d3"}}, Index: "https://pypi.org/simple",
		},
	}

	requests := pkg.Package{
		Name:      "requests",
		Version:   "2.32.3",
		Locations: locations,
		PURL:      "pkg:pypi/requests@2.32.3",
		Language:  pkg.Python,
		Type:      pkg.PythonPkg,
		Metadata: pkg.PythonUvLockEntry{
			Digests: []file.Digest{
				{Algorithm: "sha256", Value: "55365417734eb18255590a9ff9eb97e9e1da868d4ccd6402399eaf68af20a760"},
				{Algorithm: "sha256", Value: "70761cfe03c773ceb22aa2f671b4757976145175cdfca038c02654d061d6dcc6"},
			},
			Index: "https://pypi.org/simple",
			Dependencies: []pkg.PythonUvLockDependencyEntry{
				{Name: "certifi"},
				{Name: "charset-normalizer"},
				{Name: "idna"},
				{Name: "urllib3"},
			},
		},
	}

	testpkg := pkg.Package{
		Name:      "testpkg",
		Version:   "0.1.0",
		Locations: locations,
		PURL:      "pkg:pypi/testpkg@0.1.0",
		Language:  pkg.Python,
		Type:      pkg.PythonPkg,
		Metadata: pkg.PythonUvLockEntry{
			Index: ".", // virtual
			Dependencies: []pkg.PythonUvLockDependencyEntry{
				{Name: "requests"},
			},
		},
	}

	urllib3 := pkg.Package{
		Name:      "urllib3",
		Version:   "2.3.0",
		Locations: locations,
		PURL:      "pkg:pypi/urllib3@2.3.0",
		Language:  pkg.Python,
		Type:      pkg.PythonPkg,
		Metadata: pkg.PythonUvLockEntry{
			Digests: []file.Digest{
				{Algorithm: "sha256", Value: "1cee9ad369867bfdbbb48b7dd50374c0967a0bb7710050facf0dd6911440e3df"},
				{Algorithm: "sha256", Value: "f8c5449b3cf0861679ce7e0503c7b44b5ec981bec0d1d3795a07f1ba96f0204d"}}, Index: "https://pypi.org/simple",
		},
	}

	expectedPkgs := []pkg.Package{
		certifi,
		charsetNormalizer,
		idna,
		requests,
		testpkg,
		urllib3,
	}

	expectedRelationships := []artifact.Relationship{
		{
			From: certifi,
			To:   requests,
			Type: artifact.DependencyOfRelationship,
		},
		{
			From: charsetNormalizer,
			To:   requests,
			Type: artifact.DependencyOfRelationship,
		},
		{
			From: idna,
			To:   requests,
			Type: artifact.DependencyOfRelationship,
		},
		{
			From: requests,
			To:   testpkg,
			Type: artifact.DependencyOfRelationship,
		},
		{
			From: urllib3,
			To:   requests,
			Type: artifact.DependencyOfRelationship,
		},
	}

	uvLockParser := newUvLockParser(DefaultCatalogerConfig())
	pkgtest.TestFileParser(t, fixture, uvLockParser.parseUvLock, expectedPkgs, expectedRelationships)
}

func TestParseUvLockForkedVersions(t *testing.T) {
	fixture := "testdata/uv/forked-versions/uv.lock"
	locations := file.NewLocationSet(file.NewLocation(fixture))
	index := "https://pypi.org/simple"

	newPkg := func(name, version string, meta pkg.PythonUvLockEntry) pkg.Package {
		return pkg.Package{
			Name:      name,
			Version:   version,
			Locations: locations,
			PURL:      "pkg:pypi/" + name + "@" + version,
			Language:  pkg.Python,
			Type:      pkg.PythonPkg,
			Metadata:  meta,
		}
	}

	forkdemo := newPkg("forkdemo", "0.1.0", pkg.PythonUvLockEntry{
		Index: ".",
		Dependencies: []pkg.PythonUvLockDependencyEntry{
			{Name: "pandas", Markers: "python_full_version < '3.11'"},
			{Name: "pandas", Markers: "python_full_version >= '3.11'"},
		},
		Extras: []pkg.PythonUvLockExtraEntry{
			{Name: "legacy", Dependencies: []string{"numpy"}},
		},
	})
	numpy1264 := newPkg("numpy", "1.26.4", pkg.PythonUvLockEntry{Index: index})
	numpy226 := newPkg("numpy", "2.2.6", pkg.PythonUvLockEntry{Index: index})
	numpy246 := newPkg("numpy", "2.4.6", pkg.PythonUvLockEntry{Index: index})
	numpy253 := newPkg("numpy", "2.5.3", pkg.PythonUvLockEntry{Index: index})
	pandas233 := newPkg("pandas", "2.3.3", pkg.PythonUvLockEntry{
		Index: index,
		Dependencies: []pkg.PythonUvLockDependencyEntry{
			{Name: "numpy", Markers: "python_full_version < '3.10'"},
			{Name: "numpy", Markers: "python_full_version == '3.10.*'"},
		},
	})
	pandas306 := newPkg("pandas", "3.0.6", pkg.PythonUvLockEntry{
		Index: index,
		Dependencies: []pkg.PythonUvLockDependencyEntry{
			{Name: "numpy", Markers: "python_full_version == '3.11.*'"},
			{Name: "numpy", Markers: "python_full_version >= '3.12'"},
		},
	})

	dependencyOf := func(from, to pkg.Package) artifact.Relationship {
		return artifact.Relationship{From: from, To: to, Type: artifact.DependencyOfRelationship}
	}

	// each dependent links only to the versions its entries name, including through an optional dependency
	expectedRelationships := []artifact.Relationship{
		dependencyOf(pandas233, forkdemo),
		dependencyOf(pandas306, forkdemo),
		dependencyOf(numpy1264, forkdemo),
		dependencyOf(numpy1264, pandas233),
		dependencyOf(numpy226, pandas233),
		dependencyOf(numpy246, pandas306),
		dependencyOf(numpy253, pandas306),
	}

	uvLockParser := newUvLockParser(DefaultCatalogerConfig())
	pkgtest.TestFileParser(t, fixture, uvLockParser.parseUvLock, []pkg.Package{
		forkdemo,
		numpy1264,
		numpy226,
		numpy246,
		numpy253,
		pandas233,
		pandas306,
	}, expectedRelationships)
}

func TestParseUvLockWithLicenseEnrichment(t *testing.T) {
	ctx := context.TODO()
	fixture := "testdata/pypi-remote/uv.lock"
	locations := file.NewLocationSet(file.NewLocation(fixture))
	mux, url, teardown := setupPypiRegistry()
	defer teardown()
	tests := []struct {
		name             string
		fixture          string
		config           CatalogerConfig
		requestHandlers  []handlerPath
		expectedPackages []pkg.Package
	}{
		{
			name:   "search remote licenses returns the expected licenses when search is set to true",
			config: CatalogerConfig{SearchRemoteLicenses: true},
			requestHandlers: []handlerPath{
				{
					path:    "/certifi/2025.10.5/json",
					handler: generateMockPypiRegistryHandler("testdata/pypi-remote/registry_response.json"),
				},
			},
			expectedPackages: []pkg.Package{
				{
					Name:      "certifi",
					Version:   "2025.10.5",
					Locations: locations,
					PURL:      "pkg:pypi/certifi@2025.10.5",
					Licenses:  pkg.NewLicenseSet(pkg.NewLicenseWithContext(ctx, "MPL-2.0")),
					Language:  pkg.Python,
					Type:      pkg.PythonPkg,
					Metadata: pkg.PythonUvLockEntry{
						Digests: []file.Digest{
							{Algorithm: "sha256", Value: "0f212c2744a9bb6de0c56639a6f68afe01ecd92d91f14ae897c4fe7bbeeef0de"},
							{Algorithm: "sha256", Value: "47c09d31ccf2acf0be3f701ea53595ee7e0b8fa08801c6624be771df09ae7b43"},
						},
						Index:        "https://pypi.org/simple",
						Dependencies: nil,
					},
				},
			},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			// set up the mock server
			for _, handler := range tc.requestHandlers {
				mux.HandleFunc(handler.path, handler.handler)
			}
			tc.config.PypiBaseURL = url
			uvLockParser := newUvLockParser(tc.config)
			pkgtest.TestFileParser(t, fixture, uvLockParser.parseUvLock, tc.expectedPackages, nil)
		})
	}
}

func TestExtractUvExtrasIsSortedByName(t *testing.T) {
	p := uvPackage{
		OptionalDependencies: map[string]uvDependencies{
			"socks":  {{Name: "socksio"}},
			"brotli": {{Name: "brotli"}, {Name: "brotlicffi"}},
			"http2":  {{Name: "h2"}},
			"cli":    {{Name: "click"}, {Name: "rich"}},
		},
	}

	// map iteration order is randomized, so check many runs rather than one
	for i := 0; i < 50; i++ {
		var names []string
		for _, e := range extractUvExtras(p) {
			names = append(names, e.Name)
		}
		assert.Equal(t, []string{"brotli", "cli", "http2", "socks"}, names)
	}
}

func TestUvLockDigests(t *testing.T) {
	parser := newUvLockParser(DefaultCatalogerConfig())
	assertParserDigests(t, parser.parseUvLock, `version = 1
[[package]]
name = "example"
version = "1.0"
sdist = {hash = "SHA-512:c"}
wheels = [{hash = "sha256:b"}, {hash = "sha-256:a"}, {hash = "SHA256:b"}, {hash = "malformed"}, {hash = "sha256:"}]
`)

}
