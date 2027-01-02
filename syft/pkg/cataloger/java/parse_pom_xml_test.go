package java

import (
	"context"
	"os"
	"slices"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/anchore/syft/internal/archive"
	"github.com/anchore/syft/syft/artifact"
	"github.com/anchore/syft/syft/cataloging"
	"github.com/anchore/syft/syft/file"
	"github.com/anchore/syft/syft/license"
	"github.com/anchore/syft/syft/pkg"
	"github.com/anchore/syft/syft/pkg/cataloger/internal/pkgtest"
	"github.com/anchore/syft/syft/pkg/cataloger/java/internal/maven"
	maventest "github.com/anchore/syft/syft/pkg/cataloger/java/internal/maven/test"
	"github.com/anchore/syft/syft/source"
	"github.com/anchore/syft/syft/source/directorysource"
)

func Test_parsePomXML(t *testing.T) {
	pomLocation := file.NewLocationSet(file.NewLocation("pom.xml"))

	exampleJavaAppMaven := pkg.Package{
		Name:      "example-java-app-maven",
		Version:   "0.1.0",
		PURL:      "pkg:maven/org.anchore/example-java-app-maven@0.1.0",
		Language:  pkg.Java,
		Type:      pkg.JavaPkg,
		FoundBy:   pomCatalogerName,
		Locations: pomLocation,
		Metadata: pkg.JavaArchive{
			PomProject: &pkg.JavaPomProject{
				GroupID:    "org.anchore",
				ArtifactID: "example-java-app-maven",
				Version:    "0.1.0",
			},
		},
	}
	finalizePackage(&exampleJavaAppMaven)

	jodaTime := pkg.Package{
		Name:      "joda-time",
		Version:   "2.9.2",
		PURL:      "pkg:maven/com.joda/joda-time@2.9.2",
		Language:  pkg.Java,
		Type:      pkg.JavaPkg,
		FoundBy:   pomCatalogerName,
		Locations: pomLocation,
		Metadata: pkg.JavaArchive{
			PomProperties: &pkg.JavaPomProperties{
				GroupID:    "com.joda",
				ArtifactID: "joda-time",
			},
		},
	}
	finalizePackage(&jodaTime)

	junit := pkg.Package{
		Name:      "junit",
		Version:   "4.12",
		PURL:      "pkg:maven/junit/junit@4.12",
		Language:  pkg.Java,
		Type:      pkg.JavaPkg,
		FoundBy:   pomCatalogerName,
		Locations: pomLocation,
		Metadata: pkg.JavaArchive{
			PomProperties: &pkg.JavaPomProperties{
				GroupID:    "junit",
				ArtifactID: "junit",
				Scope:      "test",
			},
		},
	}
	finalizePackage(&junit)

	tests := []struct {
		dir                   string
		expected              []pkg.Package
		expectedRelationships []artifact.Relationship
	}{
		{
			dir: "testdata/pom/example-java-app-maven",
			expected: []pkg.Package{
				exampleJavaAppMaven,
				jodaTime,
				junit,
			},
			expectedRelationships: []artifact.Relationship{
				{
					From: jodaTime,
					To:   exampleJavaAppMaven,
					Type: artifact.DependencyOfRelationship,
				},
				{
					From: junit,
					To:   exampleJavaAppMaven,
					Type: artifact.DependencyOfRelationship,
				},
			},
		},
	}

	for _, test := range tests {
		t.Run(test.dir, func(t *testing.T) {
			for i := range test.expected {
				test.expected[i].Locations.Add(file.NewLocation("pom.xml"))
			}

			cat := NewPomCataloger(ArchiveCatalogerConfig{
				ArchiveSearchConfig: cataloging.ArchiveSearchConfig{
					IncludeIndexedArchives:   true,
					IncludeUnindexedArchives: true,
				},
			})

			pkgtest.TestCataloger(t, test.dir, cat, test.expected, test.expectedRelationships)
		})
	}
}

func Test_parsePomXML_excludeScopes(t *testing.T) {
	const mainPkg = "scopes-app"

	// the declared scope of each dependency in the fixture:
	//   compile-explicit: compile, compile-implicit: (none), provided-dep: provided, provided-capitalized: Provided,
	//   runtime-dep: runtime, system-dep: system, test-dep: test, property-scope-dep: ${dep.scope} (which is test)
	allDependencies := []string{
		"compile-explicit",
		"compile-implicit",
		"property-scope-dep",
		"provided-capitalized",
		"provided-dep",
		"runtime-dep",
		"system-dep",
		"test-dep",
	}

	without := func(excluded ...string) []string {
		var out []string
		for _, name := range allDependencies {
			if !slices.Contains(excluded, name) {
				out = append(out, name)
			}
		}
		return out
	}

	tests := []struct {
		name          string
		excludeScopes []string
		expected      []string // names of the dependencies that remain
	}{
		{
			name:     "nil exclusions keep everything",
			expected: allDependencies,
		},
		{
			name:          "empty exclusions keep everything",
			excludeScopes: []string{},
			expected:      allDependencies,
		},
		{
			name:          "exclude test, including a scope set from a property",
			excludeScopes: []string{"test"},
			expected:      without("test-dep", "property-scope-dep"),
		},
		{
			name:          "exclude test and provided",
			excludeScopes: []string{"test", "provided"},
			expected:      without("test-dep", "property-scope-dep", "provided-dep", "provided-capitalized"),
		},
		{
			name:          "exclusions are case-insensitive and ignore surrounding whitespace",
			excludeScopes: []string{"TEST", " Provided "},
			expected:      without("test-dep", "property-scope-dep", "provided-dep", "provided-capitalized"),
		},
		{
			name:          "a dependency without a scope is a compile dependency",
			excludeScopes: []string{"compile"},
			expected:      without("compile-explicit", "compile-implicit"),
		},
		{
			name:          "runtime and system are ordinary scopes",
			excludeScopes: []string{"runtime", "system"},
			expected:      without("runtime-dep", "system-dep"),
		},
		{
			name:          "scopes not used by any dependency exclude nothing",
			excludeScopes: []string{"import", "unknown", ""},
			expected:      allDependencies,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			expectedPackages := []string{mainPkg}
			var expectedRelationships []string
			for _, name := range test.expected {
				expectedPackages = append(expectedPackages, name)
				expectedRelationships = append(expectedRelationships, name+" [dependency-of] "+mainPkg)
			}

			cat := NewPomCataloger(ArchiveCatalogerConfig{
				MavenExcludeScopes: test.excludeScopes,
			})

			pkgtest.NewCatalogTester().
				FromDirectory(t, "testdata/pom/maven-scopes").
				WithPackageStringer(func(p pkg.Package) string { return p.Name }).
				ExpectsPackageStrings(expectedPackages).
				ExpectsRelationshipStrings(expectedRelationships).
				TestCataloger(t, cat)
		})
	}
}

func Test_parsePomXML_excludeScopesTransitive(t *testing.T) {
	mavenLocalRepoDir := "internal/maven/testdata/maven-repo"

	tests := []struct {
		name                  string
		excludeScopes         []string
		expectedPackages      []string
		expectedRelationships []string
	}{
		{
			name: "no exclusions follow every dependency",
			expectedPackages: []string{
				"transitive-top-level @ 99",
				"child-one @ 1.3.6",
				"child-two @ 2.1.90",
				"commons-lang3 @ 3.12.0",
				"commons-lang3 @ 3.113.7.8.0",
				"commons-math3.11.0 @ 3.5",
				"commons-exec @ 1.3",
			},
			expectedRelationships: []string{
				"child-one @ 1.3.6 [dependency-of] transitive-top-level @ 99",
				"child-two @ 2.1.90 [dependency-of] transitive-top-level @ 99",
				"commons-lang3 @ 3.12.0 [dependency-of] child-one @ 1.3.6",
				"commons-lang3 @ 3.113.7.8.0 [dependency-of] child-two @ 2.1.90",
				"commons-math3.11.0 @ 3.5 [dependency-of] child-two @ 2.1.90",
				"commons-exec @ 1.3 [dependency-of] child-two @ 2.1.90",
			},
		},
		{
			name:          "an excluded dependency's own pom is not followed",
			excludeScopes: []string{"test"},
			expectedPackages: []string{
				"transitive-top-level @ 99",
				"child-one @ 1.3.6",
				"commons-lang3 @ 3.12.0",
			},
			expectedRelationships: []string{
				"child-one @ 1.3.6 [dependency-of] transitive-top-level @ 99",
				"commons-lang3 @ 3.12.0 [dependency-of] child-one @ 1.3.6",
			},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			cat := NewPomCataloger(ArchiveCatalogerConfig{
				UseMavenLocalRepository:       true,
				MavenLocalRepositoryDir:       mavenLocalRepoDir,
				ResolveTransitiveDependencies: true,
				MavenExcludeScopes:            test.excludeScopes,
			})

			pkgtest.NewCatalogTester().
				FromDirectory(t, "testdata/pom/transitive-top-level").
				WithPackageStringer(func(p pkg.Package) string { return p.Name + " @ " + p.Version }).
				ExpectsPackageStrings(test.expectedPackages).
				ExpectsRelationshipStrings(test.expectedRelationships).
				TestCataloger(t, cat)
		})
	}
}

func Test_parseCommonsTextPomXMLProject(t *testing.T) {
	mavenLocalRepoDir := "internal/maven/testdata/maven-repo"
	mavenBaseURL := maventest.MockRepo(t, "internal/maven/testdata/maven-repo")

	tests := []struct {
		name     string
		dir      string
		config   ArchiveCatalogerConfig
		expected expected
	}{
		{
			name: "no resolution",
			dir:  "testdata/pom/commons-text-1.10.0",
			config: ArchiveCatalogerConfig{
				UseNetwork:              false,
				UseMavenLocalRepository: false,
			},
			expected: getCommonsTextExpectedPackages(false),
		},
		{
			name: "use network",
			dir:  "testdata/pom/commons-text-1.10.0",
			config: ArchiveCatalogerConfig{
				UseNetwork:              true,
				MavenBaseURL:            mavenBaseURL,
				UseMavenLocalRepository: false,
			},
			expected: getCommonsTextExpectedPackages(true),
		},
		{
			name: "use local repository",
			dir:  "testdata/pom/commons-text-1.10.0",
			config: ArchiveCatalogerConfig{
				UseNetwork:              false,
				UseMavenLocalRepository: true,
				MavenLocalRepositoryDir: mavenLocalRepoDir,
			},
			expected: getCommonsTextExpectedPackages(true),
		},
		{
			name: "transitive dependencies",
			dir:  "testdata/pom/transitive-top-level",
			config: ArchiveCatalogerConfig{
				UseNetwork:                    false,
				UseMavenLocalRepository:       true,
				MavenLocalRepositoryDir:       mavenLocalRepoDir,
				ResolveTransitiveDependencies: true,
			},
			expected: expectedTransientPackageData(),
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			cat := NewPomCataloger(ArchiveCatalogerConfig{
				ArchiveSearchConfig: cataloging.ArchiveSearchConfig{
					IncludeIndexedArchives:   true,
					IncludeUnindexedArchives: true,
				},
				UseNetwork:                    test.config.UseNetwork,
				MavenBaseURL:                  test.config.MavenBaseURL,
				UseMavenLocalRepository:       test.config.UseMavenLocalRepository,
				MavenLocalRepositoryDir:       test.config.MavenLocalRepositoryDir,
				ResolveTransitiveDependencies: test.config.ResolveTransitiveDependencies,
			})
			pkgtest.TestCataloger(t, test.dir, cat, test.expected.packages, test.expected.relationships)
		})
	}
}

func Test_parsePomXMLProject(t *testing.T) {
	// TODO: ideally we would have the path to the contained pom.xml, not the jar
	jarLocation := file.NewLocation("path/to/archive.jar")
	ctx := pkgtest.Context(t)
	tests := []struct {
		name     string
		project  *pkg.JavaPomProject
		licenses []pkg.License
	}{
		{
			name: "no license info",
			project: &pkg.JavaPomProject{
				Path: "testdata/pom/commons-codec.pom.xml",
				Parent: &pkg.JavaPomParent{
					GroupID:    "org.apache.commons",
					ArtifactID: "commons-parent",
					Version:    "42",
				},
				GroupID:     "commons-codec",
				ArtifactID:  "commons-codec",
				Version:     "1.11",
				Name:        "Apache Commons Codec",
				Description: "The Apache Commons Codec package contains simple encoder and decoders for various formats such as Base64 and Hexadecimal.  In addition to these widely used encoders and decoders, the codec package also maintains a collection of phonetic encoding utilities.",
				URL:         "http://commons.apache.org/proper/commons-codec/",
			},
		},
		{
			name: "with license data",
			project: &pkg.JavaPomProject{
				Path: "testdata/pom/neo4j-license-maven-plugin.pom.xml",
				Parent: &pkg.JavaPomParent{
					GroupID:    "org.sonatype.oss",
					ArtifactID: "oss-parent",
					Version:    "7",
				},
				GroupID:     "org.neo4j.build.plugins",
				ArtifactID:  "license-maven-plugin",
				Version:     "4-SNAPSHOT",
				Name:        "license-maven-plugin",
				Description: "Maven 2 plugin to check and update license headers in source files",
				URL:         "http://components.neo4j.org/license-maven-plugin/4-SNAPSHOT",
			},
			licenses: []pkg.License{
				{
					Value:          "The Apache Software License, Version 2.0",
					SPDXExpression: "", // TODO: ideally we would parse this title to get Apache-2.0 (created issue #2210 https://github.com/anchore/syft/issues/2210)
					Type:           license.Declared,
					URLs:           []string{"http://www.apache.org/licenses/LICENSE-2.0.txt"},
					Locations:      file.NewLocationSet(jarLocation),
				},
				{
					Value:          "MIT",
					SPDXExpression: "MIT",
					Type:           license.Declared,
					Locations:      file.NewLocationSet(jarLocation),
				},
				{
					Type:      license.Declared,
					URLs:      []string{"https://opensource.org/license/unlicense/"},
					Locations: file.NewLocationSet(jarLocation),
				},
			},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			fixture, err := os.Open(test.project.Path)
			assert.NoError(t, err)
			r := maven.NewResolver(nil, maven.Config{})

			pom, err := maven.ParsePomXML(fixture)
			require.NoError(t, err)

			actual := newPomProject(pkgtest.Context(t), r, fixture.Name(), pom)
			assert.NoError(t, err)
			assert.Equal(t, test.project, actual)

			licenses, err := r.ResolveLicenses(pkgtest.Context(t), pom)
			//assert.NoError(t, err)
			assert.Equal(t, test.licenses, toPkgLicenses(ctx, &jarLocation, licenses))
		})
	}
}

func Test_pomParent(t *testing.T) {
	tests := []struct {
		name     string
		input    *maven.Parent
		expected *pkg.JavaPomParent
	}{
		{
			name: "only group ID",
			input: &maven.Parent{
				GroupID: ptr("org.something"),
			},
			expected: &pkg.JavaPomParent{
				GroupID: "org.something",
			},
		},
		{
			name: "only artifact ID",
			input: &maven.Parent{
				ArtifactID: ptr("something"),
			},
			expected: &pkg.JavaPomParent{
				ArtifactID: "something",
			},
		},
		{
			name: "only Version",
			input: &maven.Parent{
				Version: ptr("something"),
			},
			expected: &pkg.JavaPomParent{
				Version: "something",
			},
		},
		{
			name:     "nil",
			input:    nil,
			expected: nil,
		},
		{
			name:     "empty",
			input:    &maven.Parent{},
			expected: nil,
		},
		{
			name: "unused field",
			input: &maven.Parent{
				RelativePath: ptr("something"),
			},
			expected: nil,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			r := maven.NewResolver(nil, maven.DefaultConfig())
			assert.Equal(t, test.expected, pomParent(pkgtest.Context(t), r, &maven.Project{Parent: test.input}))
		})
	}
}

func Test_cleanDescription(t *testing.T) {
	tests := []struct {
		name     string
		input    string
		expected string
	}{
		{
			name: "indent + multiline",
			input: `        The Apache Commons Codec package contains simple encoder and decoders for
        various formats such as Base64 and Hexadecimal.  In addition to these
        widely used encoders and decoders, the codec package also maintains a
        collection of phonetic encoding utilities.`,
			expected: "The Apache Commons Codec package contains simple encoder and decoders for various formats such as Base64 and Hexadecimal.  In addition to these widely used encoders and decoders, the codec package also maintains a collection of phonetic encoding utilities.",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			assert.Equal(t, test.expected, cleanDescription(test.input))
		})
	}
}

func Test_resolveLicenses(t *testing.T) {
	mavenURL := maventest.MockRepo(t, "internal/maven/testdata/maven-repo")
	localM2 := "internal/maven/testdata/maven-repo"
	localDir := "internal/maven/testdata/local"
	containingDir := "internal/maven/testdata/local/contains-child-1"

	expectedLicenses := []pkg.License{
		{
			Value:          "Eclipse Public License v2.0",
			SPDXExpression: "",
			Type:           license.Declared,
			URLs:           []string{"https://www.eclipse.org/legal/epl-v20.html"},
		},
	}

	tests := []struct {
		name     string
		scanDir  string
		cfg      ArchiveCatalogerConfig
		expected []pkg.License
	}{
		{
			name:    "local no resolution",
			scanDir: containingDir,
			cfg: ArchiveCatalogerConfig{
				UseMavenLocalRepository: false,
				UseNetwork:              false,
				MavenLocalRepositoryDir: "",
				MavenBaseURL:            "",
			},
			expected: nil,
		},
		{
			name:    "local all poms",
			scanDir: localDir,
			cfg: ArchiveCatalogerConfig{
				UseMavenLocalRepository: false,
				UseNetwork:              false,
			},
			expected: expectedLicenses,
		},
		{
			name:    "local m2 cache",
			scanDir: containingDir,
			cfg: ArchiveCatalogerConfig{
				UseMavenLocalRepository: true,
				MavenLocalRepositoryDir: localM2,
				UseNetwork:              false,
				MavenBaseURL:            "",
			},
			expected: expectedLicenses,
		},
		{
			name:    "local with network",
			scanDir: containingDir,
			cfg: ArchiveCatalogerConfig{
				UseMavenLocalRepository: false,
				UseNetwork:              true,
				MavenBaseURL:            mavenURL,
			},
			expected: expectedLicenses,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			cat := NewPomCataloger(test.cfg)

			ds, err := directorysource.NewFromPath(test.scanDir)
			require.NoError(t, err)

			fr, err := ds.FileResolver(source.AllLayersScope)
			require.NoError(t, err)

			ctx := pkgtest.Context(t)
			pkgs, _, err := cat.Catalog(ctx, fr)
			require.NoError(t, err)

			var child1 pkg.Package
			for _, p := range pkgs {
				if p.Name == "child-one" {
					child1 = p
					break
				}
			}
			require.Equal(t, "child-one", child1.Name)

			got := child1.Licenses.ToSlice()
			for i := range got {
				// ignore locations, just check license text
				(&got[i]).Locations = file.LocationSet{}
			}
			require.ElementsMatch(t, test.expected, got)
		})
	}
}

func Test_corruptPomXml(t *testing.T) {
	c := NewPomCataloger(DefaultArchiveCatalogerConfig())
	pkgtest.NewCatalogTester().
		FromDirectory(t, "testdata/corrupt").
		WithError().
		TestCataloger(t, c)
}

type expected struct {
	packages      []pkg.Package
	relationships []artifact.Relationship
}

func getCommonsTextExpectedPackages(resolved bool) expected {
	pomXmlLocation := file.NewLocationSet(file.NewLocation("pom.xml"))

	commonsText := pkg.Package{
		Name:     "commons-text",
		Version:  "1.10.0",
		PURL:     "pkg:maven/org.apache.commons/commons-text@1.10.0",
		Language: pkg.Java,
		Type:     pkg.JavaPkg,
		FoundBy:  pomCatalogerName,
		Metadata: pkg.JavaArchive{
			PomProject: &pkg.JavaPomProject{
				Parent: &pkg.JavaPomParent{
					GroupID:    "org.apache.commons",
					ArtifactID: "commons-parent",
					Version:    "54",
				},
				GroupID:     "org.apache.commons",
				ArtifactID:  "commons-text",
				Version:     "1.10.0",
				Name:        "Apache Commons Text",
				Description: "Apache Commons Text is a library focused on algorithms working on strings.",
				URL:         "https://commons.apache.org/proper/commons-text",
			},
		},
	}

	commonsLang3 := pkg.Package{
		Name:     "commons-lang3",
		Version:  "3.12.0",
		PURL:     "pkg:maven/org.apache.commons/commons-lang3@3.12.0",
		Language: pkg.Java,
		Type:     pkg.JavaPkg,
		FoundBy:  pomCatalogerName,
		Metadata: pkg.JavaArchive{
			PomProperties: &pkg.JavaPomProperties{
				GroupID:    "org.apache.commons",
				ArtifactID: "commons-lang3",
			},
		},
	}

	junitJupiter := pkg.Package{
		Name:     "junit-jupiter",
		Version:  "",
		PURL:     "pkg:maven/org.junit.jupiter/junit-jupiter",
		Language: pkg.Java,
		Type:     pkg.JavaPkg,
		FoundBy:  pomCatalogerName,
		Metadata: pkg.JavaArchive{
			PomProperties: &pkg.JavaPomProperties{
				GroupID:    "org.junit.jupiter",
				ArtifactID: "junit-jupiter",
				Scope:      "test",
			},
		},
	}

	assertjCore := pkg.Package{
		Name:     "assertj-core",
		Version:  "3.23.1",
		PURL:     "pkg:maven/org.assertj/assertj-core@3.23.1",
		Language: pkg.Java,
		Type:     pkg.JavaPkg,
		FoundBy:  pomCatalogerName,
		Metadata: pkg.JavaArchive{
			PomProperties: &pkg.JavaPomProperties{
				GroupID:    "org.assertj",
				ArtifactID: "assertj-core",
				Scope:      "test",
			},
		},
	}

	commonsIO := pkg.Package{
		Name:     "commons-io",
		Version:  "2.11.0",
		PURL:     "pkg:maven/commons-io/commons-io@2.11.0",
		Language: pkg.Java,
		Type:     pkg.JavaPkg,
		FoundBy:  pomCatalogerName,
		Metadata: pkg.JavaArchive{
			PomProperties: &pkg.JavaPomProperties{
				GroupID:    "commons-io",
				ArtifactID: "commons-io",
				Scope:      "test",
			},
		},
	}

	mockitoInline := pkg.Package{
		Name:     "mockito-inline",
		Version:  "4.8.0",
		PURL:     "pkg:maven/org.mockito/mockito-inline@4.8.0",
		Language: pkg.Java,
		Type:     pkg.JavaPkg,
		FoundBy:  pomCatalogerName,
		Metadata: pkg.JavaArchive{
			PomProperties: &pkg.JavaPomProperties{
				GroupID:    "org.mockito",
				ArtifactID: "mockito-inline",
				Scope:      "test",
			},
		},
	}

	js := pkg.Package{
		Name:     "js",
		Version:  "22.0.0.2",
		PURL:     "pkg:maven/org.graalvm.js/js@22.0.0.2",
		Language: pkg.Java,
		Type:     pkg.JavaPkg,
		FoundBy:  pomCatalogerName,
		Metadata: pkg.JavaArchive{
			PomProperties: &pkg.JavaPomProperties{
				GroupID:    "org.graalvm.js",
				ArtifactID: "js",
				Scope:      "test",
			},
		},
	}

	jsScriptengine := pkg.Package{
		Name:     "js-scriptengine",
		Version:  "22.0.0.2",
		PURL:     "pkg:maven/org.graalvm.js/js-scriptengine@22.0.0.2",
		Language: pkg.Java,
		Type:     pkg.JavaPkg,
		FoundBy:  pomCatalogerName,
		Metadata: pkg.JavaArchive{
			PomProperties: &pkg.JavaPomProperties{
				GroupID:    "org.graalvm.js",
				ArtifactID: "js-scriptengine",
				Scope:      "test",
			},
		},
	}

	commonsRngSimple := pkg.Package{
		Name:     "commons-rng-simple",
		Version:  "1.4",
		PURL:     "pkg:maven/org.apache.commons/commons-rng-simple@1.4",
		Language: pkg.Java,
		Type:     pkg.JavaPkg,
		FoundBy:  pomCatalogerName,
		Metadata: pkg.JavaArchive{
			PomProperties: &pkg.JavaPomProperties{
				GroupID:    "org.apache.commons",
				ArtifactID: "commons-rng-simple",
				Scope:      "test",
			},
		},
	}

	jmhCore := pkg.Package{
		Name:     "jmh-core",
		Version:  "1.35",
		PURL:     "pkg:maven/org.openjdk.jmh/jmh-core@1.35",
		Language: pkg.Java,
		Type:     pkg.JavaPkg,
		FoundBy:  pomCatalogerName,
		Metadata: pkg.JavaArchive{
			PomProperties: &pkg.JavaPomProperties{
				GroupID:    "org.openjdk.jmh",
				ArtifactID: "jmh-core",
				Scope:      "test",
			},
		},
	}

	jmhGeneratorAnnprocess := pkg.Package{
		Name:     "jmh-generator-annprocess",
		Version:  "1.35",
		PURL:     "pkg:maven/org.openjdk.jmh/jmh-generator-annprocess@1.35",
		Language: pkg.Java,
		Type:     pkg.JavaPkg,
		FoundBy:  pomCatalogerName,
		Metadata: pkg.JavaArchive{
			PomProperties: &pkg.JavaPomProperties{
				GroupID:    "org.openjdk.jmh",
				ArtifactID: "jmh-generator-annprocess",
				Scope:      "test",
			},
		},
	}

	if resolved {
		junitJupiter.Version = "5.9.1"
	}

	pkgs := []pkg.Package{
		commonsText,
		commonsLang3,
		junitJupiter,
		assertjCore,
		commonsIO,
		mockitoInline,
		js,
		jsScriptengine,
		commonsRngSimple,
		jmhCore,
		jmhGeneratorAnnprocess,
	}

	var relationships []artifact.Relationship
	for i := range pkgs {
		p := &pkgs[i]
		p.Locations = pomXmlLocation
		finalizePackage(p)
		if i == 0 {
			continue
		}
		relationships = append(relationships, artifact.Relationship{
			From: *p,
			To:   pkgs[0],
			Type: artifact.DependencyOfRelationship,
		})
	}

	return expected{pkgs, relationships}
}

func Test_isArchiveMetaPom(t *testing.T) {
	tests := []struct {
		name     string
		path     string
		expected bool
	}{
		{
			name:     "META-INF maven pom",
			path:     "META-INF/maven/com.example/my-lib/pom.xml",
			expected: true,
		},
		{
			name:     "nested META-INF maven pom",
			path:     "some/path/META-INF/maven/org.apache/commons/pom.xml",
			expected: true,
		},
		{
			name:     "project pom.xml",
			path:     "pom.xml",
			expected: false,
		},
		{
			name:     "module pom.xml",
			path:     "submodule/pom.xml",
			expected: false,
		},
		{
			name:     "META-INF but not maven",
			path:     "META-INF/pom.xml",
			expected: false,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			loc := file.NewLocation(test.path)
			assert.Equal(t, test.expected, isArchiveMetaPom(insideJar(t), loc))
		})
	}

	t.Run("only inside an extracted java archive", func(t *testing.T) {
		loc := file.NewLocation("WEB-INF/classes/META-INF/maven/com.example/my-lib/pom.xml")
		assert.False(t, isArchiveMetaPom(context.Background(), loc), "outside any archive, e.g. an exploded war")
		inTarball := archive.WithTraversal(context.Background(), &archive.Traversal{Location: file.NewLocation("/src.tar.gz")})
		assert.False(t, isArchiveMetaPom(inTarball, loc), "inside an archive java does not describe")
	})
}

// insideJar is a context as the archive cataloger task sets it up while cataloging a jar's contents.
func insideJar(t *testing.T) context.Context {
	return archive.WithTraversal(pkgtest.Context(t), &archive.Traversal{Location: file.NewLocation("/app.jar")})
}

func Test_pomCatalogerSkipsMetaInfPoms(t *testing.T) {
	// a pom.xml under META-INF/maven/ alone yields no packages: that is archive metadata, not a
	// project file
	cat := NewPomCataloger(ArchiveCatalogerConfig{
		ArchiveSearchConfig: cataloging.ArchiveSearchConfig{
			IncludeIndexedArchives:   true,
			IncludeUnindexedArchives: true,
		},
	})

	pkgtest.NewCatalogTester().
		FromDirectory(t, "testdata/pom/meta-inf-archive").
		WithContext(insideJar(t)).
		Expects(nil, nil).
		TestCataloger(t, cat)

	// the same pom outside a jar is a project file like any other
	pkgtest.NewCatalogTester().
		FromDirectory(t, "testdata/pom/meta-inf-archive").
		ExpectsAssertion(func(t *testing.T, pkgs []pkg.Package, _ []artifact.Relationship) {
			assert.NotEmpty(t, pkgs)
		}).
		TestCataloger(t, cat)
}

func Test_pomCatalogerSkipsMetaInfButKeepsProjectPom(t *testing.T) {
	// with both a project pom.xml and a META-INF/maven one, only the project pom.xml is
	// cataloged; the META-INF pom and its dependencies are ignored
	pomLocation := file.NewLocationSet(file.NewLocation("pom.xml"))

	myApp := pkg.Package{
		Name:      "my-app",
		Version:   "2.0.0",
		PURL:      "pkg:maven/org.anchore/my-app@2.0.0",
		Language:  pkg.Java,
		Type:      pkg.JavaPkg,
		FoundBy:   pomCatalogerName,
		Locations: pomLocation,
		Metadata: pkg.JavaArchive{
			PomProject: &pkg.JavaPomProject{
				GroupID:    "org.anchore",
				ArtifactID: "my-app",
				Version:    "2.0.0",
			},
		},
	}
	finalizePackage(&myApp)

	guava := pkg.Package{
		Name:      "guava",
		Version:   "31.1-jre",
		PURL:      "pkg:maven/com.google.guava/guava@31.1-jre",
		Language:  pkg.Java,
		Type:      pkg.JavaPkg,
		FoundBy:   pomCatalogerName,
		Locations: pomLocation,
		Metadata: pkg.JavaArchive{
			PomProperties: &pkg.JavaPomProperties{
				GroupID:    "com.google.guava",
				ArtifactID: "guava",
			},
		},
	}
	finalizePackage(&guava)

	expectedPkgs := []pkg.Package{myApp, guava}
	expectedRelationships := []artifact.Relationship{
		{
			From: guava,
			To:   myApp,
			Type: artifact.DependencyOfRelationship,
		},
	}

	cat := NewPomCataloger(ArchiveCatalogerConfig{
		ArchiveSearchConfig: cataloging.ArchiveSearchConfig{
			IncludeIndexedArchives:   true,
			IncludeUnindexedArchives: true,
		},
	})

	pkgtest.NewCatalogTester().
		FromDirectory(t, "testdata/pom/mixed-meta-inf-and-project").
		WithContext(insideJar(t)).
		Expects(expectedPkgs, expectedRelationships).
		TestCataloger(t, cat)
}

func expectedTransientPackageData() expected {
	epl2 := pkg.NewLicenseSet(pkg.License{
		Value: "Eclipse Public License v2.0",
		Type:  license.Declared,
		URLs:  []string{"https://www.eclipse.org/legal/epl-v20.html"},
	})
	transitiveTopLevel := pkg.Package{
		Name:    "transitive-top-level",
		Version: "99",
		Metadata: pkg.JavaArchive{
			PomProject: &pkg.JavaPomProject{
				GroupID:    "my.other.group",
				ArtifactID: "transitive-top-level",
				Version:    "99",
			},
		},
	}
	childOne := pkg.Package{
		Name:     "child-one",
		Version:  "1.3.6",
		Licenses: epl2,
		Metadata: pkg.JavaArchive{
			PomProject: &pkg.JavaPomProject{
				GroupID:    "my.org",
				ArtifactID: "child-one",
				Version:    "1.3.6",
				Parent: &pkg.JavaPomParent{
					GroupID:    "my.org",
					ArtifactID: "parent-one",
					Version:    "3.11.0",
				},
			},
			PomProperties: &pkg.JavaPomProperties{
				GroupID:    "my.org",
				ArtifactID: "child-one",
			},
		},
	}
	childTwo := pkg.Package{
		Name:     "child-two",
		Version:  "2.1.90",
		Licenses: epl2,
		Metadata: pkg.JavaArchive{
			PomProject: &pkg.JavaPomProject{
				GroupID:    "my.org",
				ArtifactID: "child-two",
				Version:    "2.1.90",
				Parent: &pkg.JavaPomParent{
					GroupID:    "my.org",
					ArtifactID: "parent-one",
					Version:    "3.11.0",
				},
			},
			PomProperties: &pkg.JavaPomProperties{
				GroupID:    "my.org",
				ArtifactID: "child-two",
				Scope:      "test",
			},
		},
	}
	commonsLang3_113_7_8_0 := pkg.Package{
		Name:    "commons-lang3",
		Version: "3.113.7.8.0",
		Metadata: pkg.JavaArchive{
			PomProperties: &pkg.JavaPomProperties{
				GroupID:    "org.apache.commons",
				ArtifactID: "commons-lang3",
			},
		},
	}
	commonsLang3_12_0 := pkg.Package{
		Name:    "commons-lang3",
		Version: "3.12.0",
		Metadata: pkg.JavaArchive{
			PomProperties: &pkg.JavaPomProperties{
				GroupID:    "org.apache.commons",
				ArtifactID: "commons-lang3",
			},
		},
	}
	commonsMath3 := pkg.Package{
		Name:    "commons-math3.11.0",
		Version: "3.5",
		Metadata: pkg.JavaArchive{
			PomProperties: &pkg.JavaPomProperties{
				GroupID:    "org.apache.commons",
				ArtifactID: "commons-math3.11.0",
			},
		},
	}
	commonsExec := pkg.Package{
		Name:    "commons-exec",
		Version: "1.3",
		Metadata: pkg.JavaArchive{
			PomProperties: &pkg.JavaPomProperties{
				GroupID:    "org.apache.commons",
				ArtifactID: "commons-exec",
			},
		},
	}

	allPackages := []*pkg.Package{
		&transitiveTopLevel,
		&childOne,
		&childTwo,
		&commonsLang3_12_0,
		&commonsLang3_113_7_8_0,
		&commonsMath3,
		&commonsExec,
	}

	for _, p := range allPackages {
		p.Language = pkg.Java
		p.Type = pkg.JavaPkg
		p.FoundBy = pomCatalogerName
		p.Locations = file.NewLocationSet(file.NewLocation("pom.xml"))
		finalizePackage(p)
	}

	pkgs := make([]pkg.Package, len(allPackages))
	for i := range allPackages {
		pkgs[i] = *allPackages[i]
	}

	depOf := func(a, b pkg.Package) artifact.Relationship {
		return artifact.Relationship{
			From: a,
			To:   b,
			Type: artifact.DependencyOfRelationship,
		}
	}

	return expected{
		packages: pkgs,
		relationships: []artifact.Relationship{
			depOf(childTwo, transitiveTopLevel),
			depOf(childOne, transitiveTopLevel),
			depOf(commonsLang3_12_0, childOne),
			depOf(commonsLang3_113_7_8_0, childTwo),
			depOf(commonsMath3, childTwo),
			depOf(commonsExec, childTwo),
		},
	}
}
