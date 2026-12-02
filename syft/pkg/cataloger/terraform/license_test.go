package terraform

import (
	"archive/zip"
	"bytes"
	"context"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/fstest"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/anchore/syft/internal/cache"
	"github.com/anchore/syft/syft/file"
	"github.com/anchore/syft/syft/internal/fileresolver"
	"github.com/anchore/syft/syft/pkg"
	"github.com/anchore/syft/syft/pkg/cataloger/internal/pkgtest"
)

func TestFindLocalLicenses(t *testing.T) {
	ctx := pkgtest.Context(t)
	resolver := fileresolver.NewFromUnindexedDirectory(filepath.Join("testdata", "with-licenses"))
	lr := newTerraformLicenseResolver(DefaultCatalogerConfig())

	t.Run("license exists", func(t *testing.T) {
		found := lr.findLocalLicenses(ctx, resolver, "", mustParseProviderAddress(t, "registry.terraform.io/hashicorp/aws", "5.72.1"))
		require.Len(t, found, 1)
		assert.Equal(t, "MIT", found[0].SPDXExpression)
	})

	t.Run("no license", func(t *testing.T) {
		found := lr.findLocalLicenses(ctx, resolver, "", mustParseProviderAddress(t, "registry.terraform.io/hashicorp/google", "6.8.0"))
		assert.Empty(t, found)
	})
}

func TestParseProviderAddress(t *testing.T) {
	tests := []struct {
		name    string
		source  string
		version string
		want    providerAddress
		wantErr string
	}{
		{
			name:    "public registry",
			source:  "registry.terraform.io/hashicorp/aws",
			version: "5.72.1",
			want:    providerAddress{host: "registry.terraform.io", namespace: "hashicorp", providerType: "aws", version: "5.72.1"},
		},
		{
			name:    "other registry",
			source:  "registry.opentofu.org/hashicorp/google",
			version: "6.8.0",
			want:    providerAddress{host: "registry.opentofu.org", namespace: "hashicorp", providerType: "google", version: "6.8.0"},
		},
		{
			name:    "registry with port",
			source:  "registry.example.com:8443/acme/widget",
			version: "1.0.0",
			want:    providerAddress{host: "registry.example.com:8443", namespace: "acme", providerType: "widget", version: "1.0.0"},
		},
		{
			name:    "host is lower-cased",
			source:  "Registry.Terraform.IO/hashicorp/aws",
			version: "5.72.1",
			want:    providerAddress{host: "registry.terraform.io", namespace: "hashicorp", providerType: "aws", version: "5.72.1"},
		},
		{
			name:    "too few segments",
			source:  "invalid",
			version: "1.0.0",
			wantErr: "expected hostname/namespace/type",
		},
		{
			name:    "too many segments",
			source:  "registry.terraform.io/hashicorp/aws/extra",
			version: "1.0.0",
			wantErr: "expected hostname/namespace/type",
		},
		{
			name:    "IPv4 host",
			source:  "169.254.169.254/hashicorp/aws",
			version: "1.0.0",
			wantErr: "is an IP address",
		},
		{
			name:    "IPv4 host with port",
			source:  "127.0.0.1:8500/hashicorp/aws",
			version: "1.0.0",
			wantErr: "is an IP address",
		},
		{
			name:    "bracketed IPv6 host with port",
			source:  "[::1]:9200/hashicorp/aws",
			version: "1.0.0",
			wantErr: "is an IP address",
		},
		{
			name:    "bracketed IPv6 host",
			source:  "[::1]/hashicorp/aws",
			version: "1.0.0",
			wantErr: "is an IP address",
		},
		{
			name:    "shorthand IPv4 host",
			source:  "127.1/hashicorp/aws",
			version: "1.0.0",
			wantErr: "is not a DNS name",
		},
		{
			name:    "empty label in host",
			source:  "localhost../hashicorp/aws",
			version: "1.0.0",
			wantErr: "is not a DNS name",
		},
		{
			name:    "empty host",
			source:  "/hashicorp/aws",
			version: "1.0.0",
			wantErr: "is not a DNS name",
		},
		{
			name:    "host with userinfo",
			source:  "user@registry.example.com/hashicorp/aws",
			version: "1.0.0",
			wantErr: "is not a DNS name",
		},
		{
			name:    "invalid port",
			source:  "registry.example.com:http/hashicorp/aws",
			version: "1.0.0",
			wantErr: "invalid port",
		},
		{
			name:    "empty namespace",
			source:  "registry.terraform.io//aws",
			version: "1.0.0",
			wantErr: "namespace",
		},
		{
			name:    "parent directory namespace",
			source:  "registry.terraform.io/../aws",
			version: "1.0.0",
			wantErr: "namespace",
		},
		{
			name:    "parent directory type",
			source:  "registry.terraform.io/hashicorp/..",
			version: "1.0.0",
			wantErr: "type",
		},
		{
			name:    "parent directory version",
			source:  "registry.terraform.io/hashicorp/aws",
			version: "..",
			wantErr: "version",
		},
		{
			name:    "current directory version",
			source:  "registry.terraform.io/hashicorp/aws",
			version: ".",
			wantErr: "version",
		},
		{
			name:    "version with slash",
			source:  "registry.terraform.io/hashicorp",
			version: "aws/5.72.1",
			wantErr: "expected hostname/namespace/type",
		},
		{
			name:    "version with slash on a full address",
			source:  "registry.terraform.io/hashicorp/aws",
			version: "5.72.1/../../google/6.8.0",
			wantErr: "version",
		},
		{
			name:    "version with backslash",
			source:  "registry.terraform.io/hashicorp/aws",
			version: `5.72.1\x`,
			wantErr: "version",
		},
		{
			name:    "namespace with star",
			source:  "registry.terraform.io/*/aws",
			version: "1.0.0",
			wantErr: "namespace",
		},
		{
			name:    "type with star",
			source:  "registry.terraform.io/hashicorp/*",
			version: "1.0.0",
			wantErr: "type",
		},
		{
			name:    "version with star",
			source:  "registry.terraform.io/hashicorp/aws",
			version: "*",
			wantErr: "version",
		},
		{
			name:    "version with other glob metacharacters",
			source:  "registry.terraform.io/hashicorp/aws",
			version: "{5,6}.?.[0-9]",
			wantErr: "version",
		},
		{
			name:    "empty version",
			source:  "registry.terraform.io/hashicorp/aws",
			version: "",
			wantErr: "version",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := parseProviderAddress(tt.source, tt.version)
			if tt.wantErr != "" {
				require.ErrorContains(t, err, tt.wantErr)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tt.want, got)
		})
	}
}

func mustParseProviderAddress(t *testing.T, source, version string) providerAddress {
	t.Helper()
	addr, err := parseProviderAddress(source, version)
	require.NoError(t, err)
	return addr
}

func TestFindRemoteLicenses(t *testing.T) {
	zipData := createTestProviderZip(t)

	// a plain-http registry is allowed when it is the configured registry base, and so is a download URL on it
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/providers/", func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, "/v1/providers/hashicorp/aws/5.72.1/download/linux/amd64", r.URL.Path)
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"download_url": "/downloads/terraform-provider-test.zip"}`)
	})
	mux.HandleFunc("/downloads/terraform-provider-test.zip", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/zip")
		w.Write(zipData)
	})
	registryServer := httptest.NewServer(mux)
	defer registryServer.Close()

	cfg := CatalogerConfig{
		SearchRemoteLicenses: true,
		RegistryBaseURL:      registryServer.URL,
	}
	lr := newTerraformLicenseResolver(cfg)
	ctx := pkgtest.Context(t)

	licenses, err := lr.findRemoteLicenses(ctx, mustParseProviderAddress(t, "registry.terraform.io/hashicorp/aws", "5.72.1"))
	require.NoError(t, err)
	require.Len(t, licenses, 1)
	assert.Equal(t, "MIT", licenses[0].SPDXExpression)
	assert.Equal(t, []string{registryServer.URL + "/downloads/terraform-provider-test.zip#LICENSE.txt"}, licenses[0].URLs)
	assert.Empty(t, licenses[0].Locations.ToSlice())
}

func TestFindRemoteLicenses_ServiceDiscovery(t *testing.T) {
	zipData := createTestProviderZip(t)

	var configuredRegistryHit bool
	configuredRegistry := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		configuredRegistryHit = true
		w.WriteHeader(http.StatusNotFound)
	}))
	defer configuredRegistry.Close()

	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/terraform.json", func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, `{"providers.v1": "/api/providers/"}`)
	})
	mux.HandleFunc("/api/providers/opentofu/random/3.6.0/download/linux/amd64", func(w http.ResponseWriter, _ *http.Request) {
		// a relative download URL should be resolved against the registry endpoint
		fmt.Fprint(w, `{"download_url": "/archives/random.zip"}`)
	})
	mux.HandleFunc("/archives/random.zip", func(w http.ResponseWriter, _ *http.Request) {
		w.Write(zipData)
	})
	otherRegistry := httptest.NewTLSServer(mux)
	defer otherRegistry.Close()

	lr := newTerraformLicenseResolver(CatalogerConfig{
		SearchRemoteLicenses: true,
		RegistryBaseURL:      configuredRegistry.URL,
	})
	lr.client.Transport = routeHostTo(otherRegistry, "example.com")

	licenses, err := lr.findRemoteLicenses(pkgtest.Context(t), mustParseProviderAddress(t, "example.com/opentofu/random", "3.6.0"))
	require.NoError(t, err)
	require.Len(t, licenses, 1)
	assert.Equal(t, "MIT", licenses[0].SPDXExpression)
	assert.Equal(t, []string{"https://example.com/archives/random.zip#LICENSE.txt"}, licenses[0].URLs)
	assert.False(t, configuredRegistryHit, "providers from other registries must not be looked up in the configured registry")
}

func TestFindRemoteLicenses_Errors(t *testing.T) {
	tests := []struct {
		name     string
		registry http.HandlerFunc
		download http.HandlerFunc
		wantErr  string
	}{
		{
			name: "registry returns non-200",
			registry: func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(http.StatusNotFound)
			},
			wantErr: "status 404",
		},
		{
			name: "registry returns empty download URL",
			registry: func(w http.ResponseWriter, _ *http.Request) {
				fmt.Fprint(w, `{"download_url": ""}`)
			},
			wantErr: "empty download URL",
		},
		{
			name: "registry returns invalid JSON",
			registry: func(w http.ResponseWriter, _ *http.Request) {
				fmt.Fprint(w, `not json`)
			},
			wantErr: "unable to decode",
		},
		{
			name: "registry response larger than the size limit",
			registry: func(w http.ResponseWriter, _ *http.Request) {
				fmt.Fprintf(w, `{"download_url": "/provider.zip", "padding": "%s"}`, strings.Repeat("a", maxRegistryResponseSize))
			},
			wantErr: "exceeds 1048576 byte size limit",
		},
		{
			name: "registry response padded past the size limit after a valid document",
			registry: func(w http.ResponseWriter, _ *http.Request) {
				fmt.Fprint(w, `{"download_url": "/provider.zip"}`+strings.Repeat(" ", maxRegistryResponseSize))
			},
			wantErr: "exceeds 1048576 byte size limit",
		},
		{
			name: "download returns non-200",
			download: func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(http.StatusForbidden)
			},
			wantErr: "status 403",
		},
		{
			name: "download is not a zip",
			download: func(w http.ResponseWriter, _ *http.Request) {
				fmt.Fprint(w, "definitely not a zip archive")
			},
			wantErr: "unable to read provider zip",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			download := tt.download
			if download == nil {
				zipData := createTestProviderZip(t)
				download = func(w http.ResponseWriter, _ *http.Request) { w.Write(zipData) }
			}
			registry := tt.registry
			if registry == nil {
				registry = func(w http.ResponseWriter, _ *http.Request) {
					fmt.Fprint(w, `{"download_url": "/provider.zip"}`)
				}
			}
			mux := http.NewServeMux()
			mux.HandleFunc("/v1/providers/", registry)
			mux.HandleFunc("/provider.zip", download)
			registryServer := httptest.NewServer(mux)
			defer registryServer.Close()

			lr := newTerraformLicenseResolver(CatalogerConfig{
				SearchRemoteLicenses: true,
				RegistryBaseURL:      registryServer.URL,
			})

			// the test cache manager bypasses caching, so each case reaches its own servers
			licenses, err := lr.findRemoteLicenses(pkgtest.Context(t), mustParseProviderAddress(t, "registry.terraform.io/hashicorp/aws", "5.72.1"))
			require.ErrorContains(t, err, tt.wantErr)
			assert.Empty(t, licenses)
		})
	}
}

func TestFindRemoteLicenses_RefusesPlainHTTPToOtherHosts(t *testing.T) {
	ctx := pkgtest.Context(t)

	t.Run("providers.v1 from service discovery", func(t *testing.T) {
		elsewhere, elsewhereHits := newRequestCounter(t)
		configured, _ := newRequestCounter(t)

		mux := http.NewServeMux()
		mux.HandleFunc("/.well-known/terraform.json", func(w http.ResponseWriter, _ *http.Request) {
			fmt.Fprintf(w, `{"providers.v1": "%s/v1/providers/"}`, elsewhere.URL)
		})
		registry := httptest.NewTLSServer(mux)
		defer registry.Close()

		lr := newTerraformLicenseResolver(CatalogerConfig{SearchRemoteLicenses: true, RegistryBaseURL: configured.URL})
		lr.client.Transport = routeHostTo(registry, "example.com")

		_, err := lr.findRemoteLicenses(ctx, mustParseProviderAddress(t, "example.com/acme/widget", "1.0.0"))
		require.ErrorContains(t, err, "only https is allowed")
		assert.Zero(t, elsewhereHits.Load(), "no request may reach the host named by providers.v1")
	})

	t.Run("download_url from the registry", func(t *testing.T) {
		elsewhere, elsewhereHits := newRequestCounter(t)

		registry := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			fmt.Fprintf(w, `{"download_url": "%s/provider.zip"}`, elsewhere.URL)
		}))
		defer registry.Close()

		lr := newTerraformLicenseResolver(CatalogerConfig{SearchRemoteLicenses: true, RegistryBaseURL: registry.URL})

		_, err := lr.findRemoteLicenses(ctx, mustParseProviderAddress(t, "registry.terraform.io/hashicorp/aws", "5.72.1"))
		require.ErrorContains(t, err, "only https is allowed")
		assert.Zero(t, elsewhereHits.Load(), "no request may reach the host named by download_url")
	})

	t.Run("redirect from an https download", func(t *testing.T) {
		elsewhere, elsewhereHits := newRequestCounter(t)
		configured, _ := newRequestCounter(t)

		mux := http.NewServeMux()
		mux.HandleFunc("/.well-known/terraform.json", func(w http.ResponseWriter, _ *http.Request) {
			fmt.Fprint(w, `{"providers.v1": "/v1/providers/"}`)
		})
		mux.HandleFunc("/v1/providers/", func(w http.ResponseWriter, _ *http.Request) {
			fmt.Fprint(w, `{"download_url": "/provider.zip"}`)
		})
		mux.HandleFunc("/provider.zip", func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, elsewhere.URL+"/provider.zip", http.StatusFound)
		})
		registry := httptest.NewTLSServer(mux)
		defer registry.Close()

		lr := newTerraformLicenseResolver(CatalogerConfig{SearchRemoteLicenses: true, RegistryBaseURL: configured.URL})
		lr.client.Transport = routeHostTo(registry, "example.com")

		_, err := lr.findRemoteLicenses(ctx, mustParseProviderAddress(t, "example.com/acme/widget", "1.0.0"))
		require.ErrorContains(t, err, "only https is allowed")
		assert.Zero(t, elsewhereHits.Load(), "no request may reach the host named by the redirect")
	})

	t.Run("download_url with user information on the configured registry", func(t *testing.T) {
		var registry *httptest.Server
		var downloads atomic.Int32
		mux := http.NewServeMux()
		mux.HandleFunc("/v1/providers/", func(w http.ResponseWriter, _ *http.Request) {
			fmt.Fprintf(w, `{"download_url": "http://user:secret@%s/provider.zip"}`, registry.Listener.Addr())
		})
		mux.HandleFunc("/provider.zip", func(_ http.ResponseWriter, _ *http.Request) {
			downloads.Add(1)
		})
		registry = httptest.NewServer(mux)
		defer registry.Close()

		lr := newTerraformLicenseResolver(CatalogerConfig{SearchRemoteLicenses: true, RegistryBaseURL: registry.URL})

		_, err := lr.findRemoteLicenses(ctx, mustParseProviderAddress(t, "registry.terraform.io/hashicorp/aws", "5.72.1"))
		require.ErrorContains(t, err, "user information")
		assert.NotContains(t, err.Error(), "secret")
		assert.Zero(t, downloads.Load())
	})
}

func TestCheckRequestURL(t *testing.T) {
	registryBase, err := url.Parse("http://registry.internal:8080/terraform")
	require.NoError(t, err)

	tests := []struct {
		url     string
		wantErr string
	}{
		{url: "https://releases.example.com/provider.zip"},
		{url: "http://registry.internal:8080/v1/providers/acme/widget/1.0.0/download/linux/amd64"},
		{url: "http://REGISTRY.internal:8080/provider.zip"},
		{url: "http://registry.internal/provider.zip", wantErr: "only https is allowed"},
		{url: "http://registry.internal:9090/provider.zip", wantErr: "only https is allowed"},
		{url: "http://releases.example.com/provider.zip", wantErr: "only https is allowed"},
		{url: "ftp://registry.internal:8080/provider.zip", wantErr: "only https is allowed"},
		{url: "https://user:pass@releases.example.com/provider.zip", wantErr: "user information"},
		{url: "https:///provider.zip", wantErr: "without a host"},
	}

	for _, tt := range tests {
		t.Run(tt.url, func(t *testing.T) {
			u, err := url.Parse(tt.url)
			require.NoError(t, err)
			err = checkRequestURL(registryBase, u)
			if tt.wantErr != "" {
				require.ErrorContains(t, err, tt.wantErr)
				return
			}
			require.NoError(t, err)
		})
	}
}

func TestGetLicenses(t *testing.T) {
	zipData := createTestProviderZip(t)
	resolver := fileresolver.NewFromUnindexedDirectory(filepath.Join("testdata", "with-licenses"))

	var registryHits int
	newRegistry := func(t *testing.T) *httptest.Server {
		mux := http.NewServeMux()
		mux.HandleFunc("/provider.zip", func(w http.ResponseWriter, _ *http.Request) {
			w.Write(zipData)
		})
		mux.HandleFunc("/v1/providers/", func(w http.ResponseWriter, r *http.Request) {
			registryHits++
			fmt.Fprint(w, `{"download_url": "/provider.zip"}`)
		})
		srv := httptest.NewServer(mux)
		t.Cleanup(srv.Close)
		return srv
	}

	tests := []struct {
		name         string
		remote       bool
		provider     string
		version      string
		wantLicense  bool
		wantLocation bool
		wantHits     int
	}{
		{
			name:         "local cache wins without touching the network",
			remote:       true,
			provider:     "registry.terraform.io/hashicorp/aws",
			version:      "5.72.1",
			wantLicense:  true,
			wantLocation: true,
			wantHits:     0,
		},
		{
			name:     "remote disabled does not touch the network",
			remote:   false,
			provider: "registry.terraform.io/hashicorp/google",
			version:  "6.8.0",
			wantHits: 0,
		},
		{
			name:        "remote used when local cache is missing",
			remote:      true,
			provider:    "registry.terraform.io/hashicorp/google",
			version:     "6.8.0",
			wantLicense: true,
			wantHits:    1,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			registryHits = 0
			srv := newRegistry(t)
			lr := newTerraformLicenseResolver(CatalogerConfig{
				SearchRemoteLicenses: tt.remote,
				RegistryBaseURL:      srv.URL,
			})

			got := lr.getLicenses(pkgtest.Context(t), resolver, "", mustParseProviderAddress(t, tt.provider, tt.version)).ToSlice()
			assert.Equal(t, tt.wantHits, registryHits)
			if !tt.wantLicense {
				assert.Empty(t, got)
				return
			}
			require.Len(t, got, 1)
			assert.Equal(t, "MIT", got[0].SPDXExpression)
			assert.Equal(t, tt.wantLocation, !got[0].Locations.Empty())
		})
	}
}

func TestFindLicensesInFS_SkipsOversizedLicenseFile(t *testing.T) {
	license := readTestLicense(t)
	lr := newTerraformLicenseResolver(DefaultCatalogerConfig())
	lr.maxLicenseFileSize = int64(len(license)) + 16

	archive := openZip(t, createZip(t,
		zipEntry{name: "LICENSE", content: append(bytes.Repeat([]byte("\n"), 32), license...)},
		zipEntry{name: "LICENSE.txt", content: license},
	))

	licenses, err := lr.findLicensesInFS(pkgtest.Context(t), "provider.zip#", archive)
	require.NoError(t, err)
	require.Len(t, licenses, 1, "the LICENSE entry is over the size limit and must not be read")
	assert.Equal(t, []string{"provider.zip#LICENSE.txt"}, licenses[0].URLs)
	assert.Equal(t, "MIT", licenses[0].SPDXExpression)
}

func TestFindLicensesInFS_BoundsReadWhenDeclaredSizeIsFalse(t *testing.T) {
	license := readTestLicense(t)
	lr := newTerraformLicenseResolver(DefaultCatalogerConfig())
	lr.maxLicenseFileSize = int64(len(license)) + 16

	padded := append(append([]byte{}, license...), bytes.Repeat([]byte("\n"), 4096)...)
	archive := understatedSizeFS{fstest.MapFS{"LICENSE": &fstest.MapFile{Data: padded}}}

	licenses, err := lr.findLicensesInFS(pkgtest.Context(t), "provider.zip#", archive)
	require.NoError(t, err)
	require.Len(t, licenses, 1)
	assert.LessOrEqual(t, len(licenses[0].Contents), int(lr.maxLicenseFileSize))
}

func TestFindLicensesInFS_StopsAtFileLimit(t *testing.T) {
	license := readTestLicense(t)
	lr := newTerraformLicenseResolver(DefaultCatalogerConfig())
	lr.maxLicenseFiles = 2

	var entries []zipEntry
	for _, dir := range []string{"a", "b", "c", "d", "e"} {
		entries = append(entries, zipEntry{name: dir + "/LICENSE", content: license})
	}

	licenses, err := lr.findLicensesInFS(pkgtest.Context(t), "provider.zip#", openZip(t, createZip(t, entries...)))
	require.NoError(t, err)
	assert.Len(t, licenses, 2)
}

func TestFindLicensesInFS_NoLicenseFiles(t *testing.T) {
	lr := newTerraformLicenseResolver(DefaultCatalogerConfig())
	archive := openZip(t, createZip(t,
		zipEntry{name: "terraform-provider-widget_v1.0.0", content: []byte("not a license")},
		zipEntry{name: "README.md", content: []byte("# widget")},
	))

	licenses, err := lr.findLicensesInFS(pkgtest.Context(t), "provider.zip#", archive)
	require.NoError(t, err)
	assert.Empty(t, licenses)
}

func TestFindRemoteLicenses_ArchiveOverSizeLimit(t *testing.T) {
	srv, _ := newTestRegistry(t)
	lr := newTerraformLicenseResolver(CatalogerConfig{SearchRemoteLicenses: true, RegistryBaseURL: srv.URL})
	lr.maxProviderZipSize = 100

	_, err := lr.findRemoteLicenses(pkgtest.Context(t), mustParseProviderAddress(t, "registry.terraform.io/hashicorp/aws", "5.72.1"))
	require.ErrorContains(t, err, "provider zip exceeds 100 byte size limit")
}

// understatedSizeFS reports every file as one byte long, as a zip entry with a false declared size would.
type understatedSizeFS struct {
	fstest.MapFS
}

func (f understatedSizeFS) ReadDir(name string) ([]fs.DirEntry, error) {
	entries, err := f.MapFS.ReadDir(name)
	for i, e := range entries {
		entries[i] = understatedSizeEntry{e}
	}
	return entries, err
}

type understatedSizeEntry struct {
	fs.DirEntry
}

func (e understatedSizeEntry) Info() (fs.FileInfo, error) {
	info, err := e.DirEntry.Info()
	if err != nil {
		return nil, err
	}
	return understatedSizeInfo{info}, nil
}

type understatedSizeInfo struct {
	fs.FileInfo
}

func (understatedSizeInfo) Size() int64 { return 1 }

func TestRemoteLicenses_MalformedEntryDoesNotPoisonCache(t *testing.T) {
	useInMemoryCache(t)
	zipData := createTestProviderZip(t)

	var registryHits int
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/providers/", func(w http.ResponseWriter, _ *http.Request) {
		registryHits++
		fmt.Fprint(w, `{"download_url": "/provider.zip"}`)
	})
	mux.HandleFunc("/provider.zip", func(w http.ResponseWriter, _ *http.Request) {
		w.Write(zipData)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	lr := newTerraformLicenseResolver(CatalogerConfig{
		SearchRemoteLicenses: true,
		RegistryBaseURL:      srv.URL,
	})
	resolver := fileresolver.NewFromUnindexedDirectory(filepath.Join("testdata", "two-providers"))

	// the first entry's address and version join into the same string as the second entry's
	pkgs := parseLockContents(t, &lr, resolver, `
provider "registry.terraform.io/hashicorp" {
  version = "aws/5.72.1"
  hashes  = []
}

provider "registry.terraform.io/hashicorp/aws" {
  version = "5.72.1"
  hashes  = []
}
`)

	require.Len(t, pkgs, 2)
	assert.True(t, pkgs[0].Licenses.Empty(), "a malformed entry gets no license lookup")
	assert.Equal(t, 1, registryHits, "the second lookup must reach the registry rather than a cached error")
	licenses := pkgs[1].Licenses.ToSlice()
	require.Len(t, licenses, 1)
	assert.Equal(t, "MIT", licenses[0].SPDXExpression)
}

func TestParseTerraformLock_InvalidAddressMakesNoRequest(t *testing.T) {
	transport := &recordingTransport{}
	lr := newTerraformLicenseResolver(CatalogerConfig{SearchRemoteLicenses: true})
	lr.client.Transport = transport
	resolver := fileresolver.NewFromUnindexedDirectory(filepath.Join("testdata", "with-licenses"))

	pkgs := parseLockContents(t, &lr, resolver, `
provider "registry.terraform.io/*/*" {
  version = "*"
  hashes  = []
}

provider "169.254.169.254/hashicorp/aws" {
  version = "5.72.1"
  hashes  = []
}
`)

	require.Len(t, pkgs, 2)
	for _, p := range pkgs {
		assert.True(t, p.Licenses.Empty(), "expected no licenses for %s", p.Name)
	}
	assert.Empty(t, transport.urls())
}

func TestFindRemoteLicenses_EmptyRegistryBaseURLUsesDefault(t *testing.T) {
	transport := &recordingTransport{}
	lr := newTerraformLicenseResolver(CatalogerConfig{SearchRemoteLicenses: true})
	lr.client.Transport = transport

	_, err := lr.findRemoteLicenses(pkgtest.Context(t), mustParseProviderAddress(t, "registry.terraform.io/hashicorp/aws", "5.72.1"))
	require.Error(t, err)
	assert.Equal(t, []string{"https://registry.terraform.io/v1/providers/hashicorp/aws/5.72.1/download/linux/amd64"}, transport.urls())
}

func TestFindRemoteLicenses_FailureIsNotCached(t *testing.T) {
	useInMemoryCache(t)
	ctx := pkgtest.Context(t)
	provider := mustParseProviderAddress(t, "registry.terraform.io/hashicorp/aws", "5.72.1")

	failing := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer failing.Close()
	working, hits := newTestRegistry(t)

	newResolver := func(base string) terraformLicenseResolver {
		return newTerraformLicenseResolver(CatalogerConfig{SearchRemoteLicenses: true, RegistryBaseURL: base})
	}
	failingResolver := newResolver(failing.URL)
	workingResolver := newResolver(working.URL)

	_, err := failingResolver.findRemoteLicenses(ctx, provider)
	require.ErrorContains(t, err, "status 503")

	licenses, err := workingResolver.findRemoteLicenses(ctx, provider)
	require.NoError(t, err)
	require.Len(t, licenses, 1)
	assert.Equal(t, "MIT", licenses[0].SPDXExpression)
	assert.Equal(t, int32(1), hits.Load())

	// the working registry's answer is cached under its own base, not served for the failing one
	_, err = failingResolver.findRemoteLicenses(ctx, provider)
	require.ErrorContains(t, err, "status 503")
}

func TestFindRemoteLicenses_SuccessIsCached(t *testing.T) {
	useInMemoryCache(t)
	ctx := pkgtest.Context(t)
	provider := mustParseProviderAddress(t, "registry.terraform.io/hashicorp/aws", "5.72.1")

	srv, hits := newTestRegistry(t)
	lr := newTerraformLicenseResolver(CatalogerConfig{SearchRemoteLicenses: true, RegistryBaseURL: srv.URL})

	for range 2 {
		licenses, err := lr.findRemoteLicenses(ctx, provider)
		require.NoError(t, err)
		require.Len(t, licenses, 1)
		assert.Equal(t, "MIT", licenses[0].SPDXExpression)
	}
	assert.Equal(t, int32(1), hits.Load(), "the second lookup must be served from the cache")
}

// newTestRegistry starts a plain-http registry that answers every download lookup with a relative download_url for
// a provider archive holding one MIT license. It returns the server and the number of download lookups it served.
func newTestRegistry(t *testing.T) (*httptest.Server, *atomic.Int32) {
	t.Helper()
	zipData := createTestProviderZip(t)
	hits := &atomic.Int32{}
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/providers/", func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		fmt.Fprint(w, `{"download_url": "/provider.zip"}`)
	})
	mux.HandleFunc("/provider.zip", func(w http.ResponseWriter, _ *http.Request) {
		w.Write(zipData)
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv, hits
}

// newRequestCounter starts a plain-http server that counts the requests it receives and answers each with a 404.
func newRequestCounter(t *testing.T) (*httptest.Server, *atomic.Int32) {
	t.Helper()
	hits := &atomic.Int32{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusNotFound)
	}))
	t.Cleanup(srv.Close)
	return srv, hits
}

// recordingTransport records the URL of every request and answers each with a 404, without using the network.
type recordingTransport struct {
	mu       sync.Mutex
	recorded []string
}

func (rt *recordingTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	rt.mu.Lock()
	rt.recorded = append(rt.recorded, req.URL.String())
	rt.mu.Unlock()
	return &http.Response{
		StatusCode: http.StatusNotFound,
		Header:     http.Header{},
		Body:       io.NopCloser(strings.NewReader("")),
		Request:    req,
	}, nil
}

func (rt *recordingTransport) urls() []string {
	rt.mu.Lock()
	defer rt.mu.Unlock()
	return append([]string(nil), rt.recorded...)
}

// routeHostTo returns a transport that trusts srv's certificate and connects to srv for requests addressed to host,
// so a test can use a DNS name for an httptest server. Requests to any other address are dialed as usual.
func routeHostTo(srv *httptest.Server, host string) *http.Transport {
	transport := srv.Client().Transport.(*http.Transport).Clone()
	dialer := &net.Dialer{}
	transport.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		if h, _, err := net.SplitHostPort(addr); err == nil && h == host {
			addr = srv.Listener.Addr().String()
		}
		return dialer.DialContext(ctx, network, addr)
	}
	return transport
}

// useInMemoryCache swaps the global cache manager for an in-memory one for the duration of the test. Resolvers
// pick up the manager when they are created, so call it before building one.
func useInMemoryCache(t *testing.T) {
	t.Helper()
	previous := cache.GetManager()
	cache.SetManager(cache.NewInMemory(time.Hour))
	t.Cleanup(func() { cache.SetManager(previous) })
}

// parseLockContents runs the lock file parser over the given contents, resolving local license files against resolver.
func parseLockContents(t *testing.T, lr *terraformLicenseResolver, resolver file.Resolver, contents string) []pkg.Package {
	t.Helper()
	reader := file.NewLocationReadCloser(file.NewLocation(".terraform.lock.hcl"), io.NopCloser(strings.NewReader(contents)))
	pkgs, _, err := lr.parseTerraformLock(pkgtest.Context(t), resolver, nil, reader)
	require.NoError(t, err)
	return pkgs
}

// createTestProviderZip returns a provider archive holding one MIT license, LICENSE.txt.
func createTestProviderZip(t *testing.T) []byte {
	t.Helper()
	return createZip(t, zipEntry{name: "LICENSE.txt", content: readTestLicense(t)})
}

// readTestLicense returns the MIT license text from the with-licenses fixture.
func readTestLicense(t *testing.T) []byte {
	t.Helper()
	licenseContent, err := os.ReadFile(filepath.Join("testdata", "with-licenses", ".terraform", "providers",
		"registry.terraform.io", "hashicorp", "aws", "5.72.1", "linux_amd64", "LICENSE.txt"))
	require.NoError(t, err)
	return licenseContent
}

type zipEntry struct {
	name    string
	content []byte
}

func createZip(t *testing.T, entries ...zipEntry) []byte {
	t.Helper()
	var buf bytes.Buffer
	w := zip.NewWriter(&buf)
	for _, e := range entries {
		entry, err := w.Create(e.name)
		require.NoError(t, err)
		_, err = entry.Write(e.content)
		require.NoError(t, err)
	}
	require.NoError(t, w.Close())
	return buf.Bytes()
}

func openZip(t *testing.T, data []byte) *zip.Reader {
	t.Helper()
	r, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	require.NoError(t, err)
	return r
}
