package terraform

import (
	"archive/zip"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"net/url"
	"path"
	"strconv"
	"strings"
	"time"

	"github.com/anchore/syft/internal"
	"github.com/anchore/syft/internal/cache"
	"github.com/anchore/syft/internal/log"
	"github.com/anchore/syft/internal/tmpdir"
	"github.com/anchore/syft/syft/file"
	"github.com/anchore/syft/syft/pkg"
	"github.com/anchore/syft/syft/pkg/cataloger/internal/licenses"
)

const (
	// registryAPITimeout bounds small JSON requests to the registry (service discovery, download lookups).
	registryAPITimeout = 10 * time.Second
	// providerDownloadTimeout bounds the provider archive download, which can be hundreds of megabytes.
	providerDownloadTimeout = 5 * time.Minute
	// maxProviderZipSize caps downloads to prevent disk exhaustion from a malicious registry.
	maxProviderZipSize = 500 * 1024 * 1024
	// maxRegistryResponseSize caps the JSON documents read from a registry (service discovery, download lookups),
	// which are a few hundred bytes in practice.
	maxRegistryResponseSize = 1024 * 1024
	// maxRedirects is the number of redirects followed per request, the same as net/http's default.
	maxRedirects = 10
	// maxLicenseFileSize caps each license file read from a provider archive. License files are read whole for
	// classification, so an archive declaring a huge LICENSE entry must not drive memory use.
	maxLicenseFileSize = 5 * 1024 * 1024
	// maxLicenseFiles caps the number of license files read from one provider archive.
	maxLicenseFiles = 20
)

type terraformLicenseResolver struct {
	cfg CatalogerConfig
	// registryBase is cfg.RegistryBaseURL parsed, or nil when it does not parse
	registryBase *url.URL
	licenseCache cache.Resolver[[]pkg.License]
	client       *http.Client

	// limits on what is read from a provider archive, set from the constants above
	maxProviderZipSize int64
	maxLicenseFileSize int64
	maxLicenseFiles    int
}

func newTerraformLicenseResolver(cfg CatalogerConfig) terraformLicenseResolver {
	if cfg.RegistryBaseURL == "" {
		cfg.RegistryBaseURL = defaultRegistryBaseURL
	}
	registryBase, err := url.Parse(cfg.RegistryBaseURL)
	if err != nil {
		log.WithFields("error", err, "url", cfg.RegistryBaseURL).Debug("unable to parse terraform registry base URL")
		registryBase = nil
	}
	return terraformLicenseResolver{
		cfg:          cfg,
		registryBase: registryBase,
		// failed lookups are not cached: a transient registry failure must not blank out a provider's license
		// for the lifetime of the cache entry (see the javascript cataloger's license resolver)
		licenseCache: cache.GetResolver[[]pkg.License]("terraform", "v1"),
		client: &http.Client{
			CheckRedirect: func(req *http.Request, via []*http.Request) error {
				if len(via) >= maxRedirects {
					return fmt.Errorf("stopped after %d redirects", maxRedirects)
				}
				return checkRequestURL(registryBase, req.URL)
			},
		},
		maxProviderZipSize: maxProviderZipSize,
		maxLicenseFileSize: maxLicenseFileSize,
		maxLicenseFiles:    maxLicenseFiles,
	}
}

// checkRequestURL decides whether a remote lookup may send a request to u. The registry response, a service
// discovery document or a redirect can name any URL, so every request must use https, except one on the same scheme
// and host as the configured registry base, which the person running syft chose. URLs carrying credentials are refused.
func checkRequestURL(registryBase, u *url.URL) error {
	switch {
	case u.User != nil:
		return fmt.Errorf("refusing URL with user information: %s", u.Redacted())
	case u.Host == "":
		return fmt.Errorf("refusing URL without a host: %s", u)
	case u.Scheme == "https":
		return nil
	case registryBase != nil && u.Scheme == registryBase.Scheme && strings.EqualFold(u.Host, registryBase.Host):
		return nil
	}
	return fmt.Errorf("refusing %s URL %s: only https is allowed outside the configured registry", u.Scheme, u)
}

// newRequest builds a GET request for rawURL after checking it with checkRequestURL.
func (r *terraformLicenseResolver) newRequest(ctx context.Context, rawURL string) (*http.Request, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, fmt.Errorf("unable to create request: %w", err)
	}
	if err := checkRequestURL(r.registryBase, req.URL); err != nil {
		return nil, err
	}
	return req, nil
}

func (r *terraformLicenseResolver) getLicenses(ctx context.Context, resolver file.Resolver, lockFileDir string, provider providerAddress) pkg.LicenseSet {
	found := r.findLocalLicenses(ctx, resolver, lockFileDir, provider)
	if len(found) > 0 {
		return pkg.NewLicenseSet(found...)
	}

	if r.cfg.SearchRemoteLicenses {
		remoteLicenses, err := r.findRemoteLicenses(ctx, provider)
		if err != nil {
			log.WithFields("error", err, "provider", provider).Debug("unable to fetch terraform provider licenses from registry")
		}
		if len(remoteLicenses) > 0 {
			return pkg.NewLicenseSet(remoteLicenses...)
		}
	}

	return pkg.NewLicenseSet()
}

func (r *terraformLicenseResolver) findLocalLicenses(ctx context.Context, resolver file.Resolver, lockFileDir string, provider providerAddress) []pkg.License {
	glob := path.Join(lockFileDir, ".terraform", "providers", provider.host, provider.namespace, provider.providerType, provider.version, "*", "*")
	return licenses.FindByGlob(ctx, resolver, glob)
}

func (r *terraformLicenseResolver) findRemoteLicenses(ctx context.Context, provider providerAddress) ([]pkg.License, error) {
	key := path.Join(url.PathEscape(r.registryBaseFor(provider.host)), provider.host, provider.namespace, provider.providerType, provider.version)
	return r.licenseCache.Resolve(key, func() ([]pkg.License, error) {
		return r.downloadAndScanProvider(ctx, provider)
	})
}

// registryBaseFor returns the registry that lookups for providers from the given host are sent to: the configured
// RegistryBaseURL for the public Terraform Registry, and the host itself (via service discovery) for any other.
func (r *terraformLicenseResolver) registryBaseFor(host string) string {
	if host == defaultRegistryHost {
		return r.cfg.RegistryBaseURL
	}
	return (&url.URL{Scheme: "https", Host: host}).String()
}

func (r *terraformLicenseResolver) downloadAndScanProvider(ctx context.Context, provider providerAddress) ([]pkg.License, error) {
	providersAPI, err := r.providersAPIBaseURL(ctx, provider.host)
	if err != nil {
		return nil, fmt.Errorf("unable to resolve providers API for registry %q: %w", provider.host, err)
	}

	downloadURL, err := r.getProviderDownloadURL(ctx, providersAPI, provider)
	if err != nil {
		return nil, fmt.Errorf("unable to get download URL for provider %s: %w", provider, err)
	}

	td := tmpdir.FromContext(ctx)
	if td == nil {
		return nil, fmt.Errorf("no temp dir factory in context")
	}
	tmpFile, cleanupFile, err := td.NewFile("terraform-provider-*.zip")
	if err != nil {
		return nil, fmt.Errorf("unable to create temp file: %w", err)
	}
	defer cleanupFile()
	defer internal.CloseAndLogError(tmpFile, tmpFile.Name())

	size, err := r.downloadProviderZip(ctx, downloadURL, tmpFile)
	if err != nil {
		return nil, fmt.Errorf("unable to download provider archive for %s: %w", provider, err)
	}

	zipReader, err := zip.NewReader(tmpFile, size)
	if err != nil {
		return nil, fmt.Errorf("unable to read provider zip: %w", err)
	}

	return r.findLicensesInFS(ctx, downloadURL+"#", zipReader)
}

// providerAddress is a provider source address and version from a lock file that has passed parseProviderAddress.
// Its fields are safe to use as path segments in a glob, a cache key or a URL.
type providerAddress struct {
	host         string
	namespace    string
	providerType string
	version      string
}

func (a providerAddress) String() string {
	return fmt.Sprintf("%s/%s/%s@%s", a.host, a.namespace, a.providerType, a.version)
}

// parseProviderAddress validates a provider source address like "registry.terraform.io/hashicorp/aws" and its
// locked version. The host must be a DNS name with an optional port, not an IP address. The namespace, type and
// version must each be a single path segment that is not "." or "..", with no glob metacharacters.
func parseProviderAddress(source, version string) (providerAddress, error) {
	parts := strings.Split(source, "/")
	if len(parts) != 3 {
		return providerAddress{}, fmt.Errorf("invalid provider address %q: expected hostname/namespace/type", source)
	}
	host := strings.ToLower(parts[0])
	if err := validateRegistryHost(host); err != nil {
		return providerAddress{}, fmt.Errorf("invalid provider address %q: %w", source, err)
	}
	for _, segment := range []struct{ name, value string }{
		{"namespace", parts[1]},
		{"type", parts[2]},
		{"version", version},
	} {
		if err := validatePathSegment(segment.value); err != nil {
			return providerAddress{}, fmt.Errorf("invalid provider %s %q for %q: %w", segment.name, segment.value, source, err)
		}
	}
	return providerAddress{
		host:         host,
		namespace:    parts[1],
		providerType: parts[2],
		version:      version,
	}, nil
}

// validateRegistryHost accepts a lower-case DNS name with an optional port, and rejects IP literals.
func validateRegistryHost(host string) error {
	if strings.HasPrefix(host, "[") {
		return fmt.Errorf("registry host %q is an IP address", host)
	}
	name := host
	if i := strings.LastIndex(host, ":"); i >= 0 {
		name = host[:i]
		port, err := strconv.Atoi(host[i+1:])
		if err != nil || port < 1 || port > 65535 || strconv.Itoa(port) != host[i+1:] {
			return fmt.Errorf("registry host %q has an invalid port", host)
		}
	}
	if net.ParseIP(name) != nil {
		return fmt.Errorf("registry host %q is an IP address", host)
	}
	if !isDNSName(name) {
		return fmt.Errorf("registry host %q is not a DNS name", host)
	}
	return nil
}

// isDNSName reports whether name is a lower-case DNS name of letters, digits and hyphens. The last label may not be
// all digits, which also refuses shorthand IPv4 forms such as "127.1" that net.ParseIP does not accept.
func isDNSName(name string) bool {
	if name == "" || len(name) > 253 {
		return false
	}
	labels := strings.Split(name, ".")
	for _, label := range labels {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, c := range label {
			if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' {
				return false
			}
		}
	}
	last := labels[len(labels)-1]
	return strings.Trim(last, "0123456789") != ""
}

// validatePathSegment rejects a namespace, type or version that could change the shape of a path or glob built from it.
func validatePathSegment(segment string) error {
	switch {
	case segment == "":
		return fmt.Errorf("empty")
	case segment == "." || segment == "..":
		return fmt.Errorf("relative path segment")
	case strings.ContainsAny(segment, `/\`):
		return fmt.Errorf("contains a path separator")
	case strings.ContainsAny(segment, "*?[]{}"):
		return fmt.Errorf("contains a glob metacharacter")
	}
	return nil
}

// providersAPIBaseURL returns the base URL of the providers API for the registry at the given host. Providers from
// the public Terraform Registry use the configured RegistryBaseURL, which must implement the provider registry
// protocol; providers from any other registry (e.g. OpenTofu or a private registry) are resolved via the registry's
// service discovery document.
func (r *terraformLicenseResolver) providersAPIBaseURL(ctx context.Context, host string) (string, error) {
	if host == defaultRegistryHost {
		return url.JoinPath(r.cfg.RegistryBaseURL, "v1", "providers")
	}

	base := &url.URL{Scheme: "https", Host: host}
	var discovery struct {
		ProvidersV1 string `json:"providers.v1"`
	}
	if err := r.getJSON(ctx, base.JoinPath(".well-known", "terraform.json").String(), &discovery); err != nil {
		return "", fmt.Errorf("service discovery failed: %w", err)
	}
	if discovery.ProvidersV1 == "" {
		return "", fmt.Errorf("registry does not support the providers.v1 protocol")
	}

	ref, err := url.Parse(discovery.ProvidersV1)
	if err != nil {
		return "", fmt.Errorf("invalid providers.v1 URL %q: %w", discovery.ProvidersV1, err)
	}
	return base.ResolveReference(ref).String(), nil
}

func (r *terraformLicenseResolver) getProviderDownloadURL(ctx context.Context, providersAPI string, provider providerAddress) (string, error) {
	apiURL, err := url.Parse(providersAPI)
	if err != nil {
		return "", fmt.Errorf("unable to build registry URL: %w", err)
	}
	// license content is platform-independent, so any published platform will do
	reqURL := apiURL.JoinPath(
		url.PathEscape(provider.namespace), url.PathEscape(provider.providerType), url.PathEscape(provider.version),
		"download", "linux", "amd64",
	).String()

	log.WithFields("url", reqURL).Info("querying terraform registry for provider download URL")

	var dlResp struct {
		DownloadURL string `json:"download_url"`
	}
	if err := r.getJSON(ctx, reqURL, &dlResp); err != nil {
		return "", err
	}
	if dlResp.DownloadURL == "" {
		return "", fmt.Errorf("terraform registry returned empty download URL for %s", provider)
	}

	// the download URL may be relative to the registry endpoint
	base, err := url.Parse(reqURL)
	if err != nil {
		return "", err
	}
	ref, err := url.Parse(dlResp.DownloadURL)
	if err != nil {
		return "", fmt.Errorf("invalid download URL %q: %w", dlResp.DownloadURL, err)
	}
	return base.ResolveReference(ref).String(), nil
}

func (r *terraformLicenseResolver) getJSON(ctx context.Context, reqURL string, out any) error {
	ctx, cancel := context.WithTimeout(ctx, registryAPITimeout)
	defer cancel()

	req, err := r.newRequest(ctx, reqURL)
	if err != nil {
		return err
	}

	resp, err := r.client.Do(req)
	if err != nil {
		return fmt.Errorf("unable to query terraform registry: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("terraform registry returned status %d for %s", resp.StatusCode, reqURL)
	}

	// read one byte past the limit so a response of exactly maxRegistryResponseSize is still accepted
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxRegistryResponseSize+1))
	if err != nil {
		return fmt.Errorf("unable to read terraform registry response: %w", err)
	}
	if len(body) > maxRegistryResponseSize {
		return fmt.Errorf("terraform registry response for %s exceeds %d byte size limit", reqURL, maxRegistryResponseSize)
	}

	if err := json.Unmarshal(body, out); err != nil {
		return fmt.Errorf("unable to decode terraform registry response: %w", err)
	}
	return nil
}

// downloadProviderZip streams the provider archive into dst, returning the number of bytes written.
func (r *terraformLicenseResolver) downloadProviderZip(ctx context.Context, downloadURL string, dst io.WriteSeeker) (int64, error) {
	log.WithFields("url", downloadURL).Info("downloading terraform provider archive")

	ctx, cancel := context.WithTimeout(ctx, providerDownloadTimeout)
	defer cancel()

	req, err := r.newRequest(ctx, downloadURL)
	if err != nil {
		return 0, err
	}

	resp, err := r.client.Do(req)
	if err != nil {
		return 0, fmt.Errorf("unable to download provider: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		return 0, fmt.Errorf("provider download returned status %d", resp.StatusCode)
	}

	// read one byte past the limit so an archive of exactly the limit is still accepted
	size, err := io.Copy(dst, io.LimitReader(resp.Body, r.maxProviderZipSize+1))
	if err != nil {
		return 0, fmt.Errorf("unable to download provider zip: %w", err)
	}
	if size > r.maxProviderZipSize {
		return 0, fmt.Errorf("provider zip exceeds %d byte size limit", r.maxProviderZipSize)
	}

	if _, err := dst.Seek(0, io.SeekStart); err != nil {
		return 0, fmt.Errorf("unable to seek provider zip: %w", err)
	}
	return size, nil
}

// findLicensesInFS classifies the license-named files in a provider archive. A file whose size is over
// maxLicenseFileSize is skipped, the rest are read under that limit, and at most maxLicenseFiles are read.
func (r *terraformLicenseResolver) findLicensesInFS(ctx context.Context, urlPrefix string, fsys fs.FS) ([]pkg.License, error) {
	var out []pkg.License
	var filesRead int
	err := fs.WalkDir(fsys, ".", func(filePath string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d == nil || d.IsDir() {
			return nil
		}
		if !licenses.IsLicenseFile(d.Name()) {
			return nil
		}
		if filesRead >= r.maxLicenseFiles {
			log.WithFields("limit", r.maxLicenseFiles).Debug("stopped reading license files in provider archive at the limit")
			return fs.SkipAll
		}
		info, err := d.Info()
		if err != nil {
			log.WithFields("error", err, "path", filePath).Debug("unable to stat license file in provider archive")
			return nil
		}
		// for a zip entry this is the declared uncompressed size; the read below is bounded too, in case it is false
		if size := info.Size(); size < 0 || size > r.maxLicenseFileSize {
			log.WithFields("path", filePath, "size", size, "limit", r.maxLicenseFileSize).Debug("skipping license file in provider archive over the size limit")
			return nil
		}
		rdr, err := fsys.Open(filePath)
		if err != nil {
			log.WithFields("error", err, "path", filePath).Debug("unable to open license file in provider archive")
			return nil
		}
		defer internal.CloseAndLogError(rdr, filePath)
		filesRead++

		limited := io.NopCloser(io.LimitReader(rdr, r.maxLicenseFileSize))
		foundLicenses := pkg.NewLicensesFromReadCloserWithContext(ctx, file.NewLocationReadCloser(file.NewLocation(filePath), limited))
		for _, l := range foundLicenses {
			l.URLs = []string{urlPrefix + filePath}
			l.Locations = file.NewLocationSet()
			out = append(out, l)
		}
		return nil
	})
	return out, err
}
