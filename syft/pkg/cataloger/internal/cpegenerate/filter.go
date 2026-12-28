package cpegenerate

import (
	"strings"

	"github.com/anchore/syft/syft/cpe"
	"github.com/anchore/syft/syft/pkg"
)

const jenkinsName = "jenkins"

// filterFn instances should return true if the given CPE attributes should be removed from a collection for the given package
type filterFn func(cpe cpe.Attributes, p pkg.Package) bool

var cpeFilters = []filterFn{
	disallowJiraClientServerMismatch,
	disallowNettyCPEForIntegrations,
	disallowTomcatServerCPEForEmbeddedEL,
	disallowJenkinsServerCPEForPluginPackage,
	disallowJenkinsCPEsNotAssociatedWithJenkins,
	disallowNonParseableCPEs,
}

func filter(cpes []cpe.Attributes, p pkg.Package, filters ...filterFn) (result []cpe.Attributes) {
cpeLoop:
	for _, c := range cpes {
		for _, fn := range filters {
			if fn(c, p) {
				continue cpeLoop
			}
		}
		// all filter functions passed on filtering this CPE
		result = append(result, c)
	}
	return result
}

func disallowNonParseableCPEs(c cpe.Attributes, _ pkg.Package) bool {
	v := c.String()
	_, err := cpe.NewAttributes(v)

	cannotParse := err != nil

	return cannotParse
}

// jenkins plugins should not match against jenkins
func disallowJenkinsServerCPEForPluginPackage(c cpe.Attributes, p pkg.Package) bool {
	if p.Type == pkg.JenkinsPluginPkg && c.Product == jenkinsName {
		return true
	}
	return false
}

// filter to account that packages that are not for jenkins but have a Attributes generated that will match against jenkins
func disallowJenkinsCPEsNotAssociatedWithJenkins(c cpe.Attributes, p pkg.Package) bool {
	// jenkins server should only match against a product with the name jenkins
	if c.Product == jenkinsName && !strings.Contains(strings.ToLower(p.Name), jenkinsName) {
		if c.Vendor == cpe.Any || c.Vendor == jenkinsName || c.Vendor == "cloudbees" {
			return true
		}
	}
	return false
}

// filter to account for packages which are jira client packages but have a Attributes that will match against jira
func disallowJiraClientServerMismatch(c cpe.Attributes, p pkg.Package) bool {
	// jira / atlassian should not apply to clients
	if c.Product == "jira" && strings.Contains(strings.ToLower(p.Name), "client") {
		if c.Vendor == cpe.Any || c.Vendor == "jira" || c.Vendor == "atlassian" {
			return true
		}
	}
	return false
}

// These integrations use Netty but their versions don't describe the Netty dependency.
func disallowNettyCPEForIntegrations(c cpe.Attributes, p pkg.Package) bool {
	if p.Type != pkg.JavaPkg || c.Vendor != "netty" || c.Product != "netty" {
		return false
	}
	switch p.Name {
	case "reactor-netty-core", "reactor-netty-http", "grpc-netty":
		return true
	}
	return false
}

// disallowTomcatServerCPEForEmbeddedEL prevents the server-level Tomcat CPE from being
// assigned to the EL-only embedded artifact. Keep its artifact-specific CPE candidates.
func disallowTomcatServerCPEForEmbeddedEL(c cpe.Attributes, p pkg.Package) bool {
	if c.Vendor != "apache" || c.Product != "tomcat" {
		return false
	}

	metadata, ok := p.Metadata.(pkg.JavaArchive)
	if !ok || metadata.PomProperties == nil {
		return false
	}

	return metadata.PomProperties.GroupID == "org.apache.tomcat.embed" && metadata.PomProperties.ArtifactID == "tomcat-embed-el"
}
