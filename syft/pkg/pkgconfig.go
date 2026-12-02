package pkg

type PkgConfigPackage struct {
	Name string `json:"name"`

	Version string `json:"version"`

	Description string `json:"description"`

	URL string `json:"url"`

	Requires map[string]string `json:"requires"`
}
