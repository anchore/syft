package capabilities

// Provider is optionally implemented by a pkg.Cataloger to describe its own capabilities (pkg.Cataloger itself is
// unchanged). Package catalogers returned by exp.SelectedPackageCatalogers implement it without being constructed,
// answering from capabilities.yaml for built-in catalogers. Custom catalogers can implement it to be described the same way,
// or be created with exp.LazyPackageCataloger configured WithCapabilities.
type Provider interface {
	Capabilities() (CatalogerEntry, bool)
}
