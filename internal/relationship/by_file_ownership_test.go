package relationship

import (
	"testing"

	"github.com/google/go-cmp/cmp"
	"github.com/stretchr/testify/require"

	"github.com/anchore/syft/internal/cmptest"
	"github.com/anchore/syft/syft/artifact"
	"github.com/anchore/syft/syft/file"
	"github.com/anchore/syft/syft/pkg"
)

type mockFR struct {
	file.Resolver
	translate map[string]string
}

func (m mockFR) FilesByPath(paths ...string) ([]file.Location, error) {
	var results []file.Location
	for _, p := range paths {
		tPath, ok := m.translate[p]
		if !ok {
			tPath = p
		}
		results = append(results, file.NewLocation(tPath))
	}
	return results, nil
}

func TestOwnershipByFilesRelationship(t *testing.T) {

	tests := []struct {
		name     string
		resolver file.Resolver
		setup    func(t testing.TB) ([]pkg.Package, []artifact.Relationship)
	}{
		{
			name: "owns-by-real-path",
			setup: func(t testing.TB) ([]pkg.Package, []artifact.Relationship) {
				parent := pkg.Package{
					Locations: file.NewLocationSet(
						file.NewVirtualLocation("/a/path", "/another/path"),
						file.NewVirtualLocation("/b/path", "/bee/path"),
					),
					Type: pkg.RpmPkg,
					Metadata: pkg.RpmDBEntry{
						Files: []pkg.RpmFileRecord{
							{Path: "/owning/path/1"},
							{Path: "/owning/path/2"},
							{Path: "/d/path"},
						},
					},
				}
				parent.SetID()

				child := pkg.Package{
					Locations: file.NewLocationSet(
						file.NewVirtualLocation("/c/path", "/another/path"),
						file.NewVirtualLocation("/d/path", "/another/path"),
					),
					Type: pkg.NpmPkg,
				}
				child.SetID()

				relationship := artifact.Relationship{
					From: parent,
					To:   child,
					Type: artifact.OwnershipByFileOverlapRelationship,
					Data: ownershipByFilesMetadata{
						Files: []string{
							"/d/path",
						},
					},
				}

				return []pkg.Package{parent, child}, []artifact.Relationship{relationship}
			},
		},
		{
			name: "package-within-archive-is-not-a-file-owner",
			setup: func(t testing.TB) ([]pkg.Package, []artifact.Relationship) {
				nestedOwner := pkg.Package{
					Locations: file.NewLocationSet(file.NewLocationFromCoordinates(file.Coordinates{
						RealPath: "/rootfs.tar",
						FullPath: "/rootfs.tar!/var/lib/rpm/Packages",
					})),
					Type: pkg.RpmPkg,
					Metadata: pkg.RpmDBEntry{
						Files: []pkg.RpmFileRecord{{Path: "/d/path"}},
					},
				}
				nestedOwner.SetID()

				child := pkg.Package{
					Locations: file.NewLocationSet(file.NewLocation("/d/path")),
					Type:      pkg.BinaryPkg,
				}
				child.SetID()

				return []pkg.Package{nestedOwner, child}, nil
			},
		},
		{
			// The package manager owns the archive's contents too. Consumers use this relationship
			// to apply distro advisories to bundled dependencies.
			name: "top-level-owner-of-an-archive-does-not-own-packages-within-it",
			setup: func(t testing.TB) ([]pkg.Package, []artifact.Relationship) {
				parent := pkg.Package{
					Locations: file.NewLocationSet(file.NewLocation("/var/lib/rpm/Packages")),
					Type:      pkg.RpmPkg,
					Metadata: pkg.RpmDBEntry{
						Files: []pkg.RpmFileRecord{{Path: "/opt/bundle.tar"}},
					},
				}
				parent.SetID()

				child := pkg.Package{
					Locations: file.NewLocationSet(file.NewLocationFromCoordinates(file.Coordinates{
						RealPath: "/opt/bundle.tar",
						FullPath: "/opt/bundle.tar!/lib/thing.jar",
					})),
					Type: pkg.JavaPkg,
				}
				child.SetID()

				return []pkg.Package{parent, child}, []artifact.Relationship{{
					From: parent,
					To:   child,
					Type: artifact.OwnershipByFileOverlapRelationship,
					Data: ownershipByFilesMetadata{Files: []string{"/opt/bundle.tar"}},
				}}
			},
		},
		{
			name: "only-real-file-owner-gets-ownership-relationship-not-symlink-owner",
			resolver: mockFR{
				translate: map[string]string{
					"/usr/bin/jenkins.war-symlink": "/usr/share/jenkins/jenkins.war", // symlink to the real file
				},
			},
			setup: func(t testing.TB) ([]pkg.Package, []artifact.Relationship) {
				// Package that owns the symlink
				symlinkOwner := pkg.Package{
					Type: pkg.ApkPkg,
					Metadata: pkg.ApkDBEntry{
						Package: "jenkins-symlink-pkg",
						Files: []pkg.ApkFileRecord{
							{Path: "/usr/bin/jenkins.war-symlink"}, // this symlinks to the real file
						},
					},
				}
				symlinkOwner.SetID()

				// Package that owns the real file
				realFileOwner := pkg.Package{
					Type: pkg.ApkPkg,
					Metadata: pkg.ApkDBEntry{
						Package: "jenkins-real-pkg",
						Files: []pkg.ApkFileRecord{
							{Path: "/usr/share/jenkins/jenkins.war"}, // the real file
						},
					},
				}
				realFileOwner.SetID()

				// A third package that is "located at" the real file path
				// This simulates a package being discovered at the jenkins.war location
				consumerPackage := pkg.Package{
					Type: pkg.JavaPkg,
					Locations: file.NewLocationSet(
						file.NewVirtualLocation("/usr/share/jenkins/jenkins.war", "/usr/share/jenkins/jenkins.war"),
					),
				}
				consumerPackage.SetID()

				// Only the real file owner should have an ownership relationship with the consumer package
				// The symlink owner should NOT have a relationship with the consumer
				relationship := artifact.Relationship{
					From: realFileOwner,
					To:   consumerPackage,
					Type: artifact.OwnershipByFileOverlapRelationship,
					Data: ownershipByFilesMetadata{
						Files: []string{
							"/usr/share/jenkins/jenkins.war",
						},
					},
				}

				return []pkg.Package{symlinkOwner, realFileOwner, consumerPackage}, []artifact.Relationship{relationship}
			},
		},
		{
			name: "misses-by-dead-symlink",
			resolver: mockFR{
				translate: map[string]string{
					"/bin/gzip": "", // treat this as a dead symlink
				},
			},
			setup: func(t testing.TB) ([]pkg.Package, []artifact.Relationship) {
				parent := pkg.Package{
					Type: pkg.DebPkg,
					Metadata: pkg.DpkgDBEntry{
						Files: []pkg.DpkgFileRecord{
							{Path: "/bin/gzip"}, // this symlinks to gzip via /bin -> /usr/bin
						},
					},
				}
				parent.SetID()

				child := pkg.Package{
					Locations: file.NewLocationSet(
						file.NewVirtualLocation("/usr/bin/gzip", "/usr/bin/gzip"),
					),
					Type: pkg.BinaryPkg,
				}
				child.SetID()

				return []pkg.Package{parent, child}, nil // importantly, no relationship is expected
			},
		},
		{
			name: "owns-by-symlink",
			resolver: mockFR{
				translate: map[string]string{
					"/bin/gzip": "/usr/bin/gzip", // if there is a string path of /bin/gzip then return the real path of /usr/bin/gzip
				},
			},
			setup: func(t testing.TB) ([]pkg.Package, []artifact.Relationship) {
				parent := pkg.Package{
					Type: pkg.DebPkg,
					Metadata: pkg.DpkgDBEntry{
						Files: []pkg.DpkgFileRecord{
							{Path: "/bin/gzip"}, // this symlinks to gzip via /bin -> /usr/bin
						},
					},
				}
				parent.SetID()

				child := pkg.Package{
					Locations: file.NewLocationSet(
						file.NewVirtualLocation("/usr/bin/gzip", "/usr/bin/gzip"),
					),
					Type: pkg.BinaryPkg,
				}
				child.SetID()

				relationship := artifact.Relationship{
					From: parent,
					To:   child,
					Type: artifact.OwnershipByFileOverlapRelationship,
					Data: ownershipByFilesMetadata{
						Files: []string{
							"/usr/bin/gzip",
						},
					},
				}

				return []pkg.Package{parent, child}, []artifact.Relationship{relationship}
			},
		},
		{
			name: "owns-by-virtual-path",
			setup: func(t testing.TB) ([]pkg.Package, []artifact.Relationship) {
				parent := pkg.Package{
					Locations: file.NewLocationSet(
						file.NewVirtualLocation("/a/path", "/some/other/path"),
						file.NewVirtualLocation("/b/path", "/bee/path"),
					),
					Type: pkg.RpmPkg,
					Metadata: pkg.RpmDBEntry{
						Files: []pkg.RpmFileRecord{
							{Path: "/owning/path/1"},
							{Path: "/owning/path/2"},
							{Path: "/another/path"},
						},
					},
				}
				parent.SetID()

				child := pkg.Package{
					Locations: file.NewLocationSet(
						file.NewVirtualLocation("/c/path", "/another/path"),
						file.NewLocation("/d/path"),
					),
					Type: pkg.NpmPkg,
				}
				child.SetID()

				relationship := artifact.Relationship{
					From: parent,
					To:   child,
					Type: artifact.OwnershipByFileOverlapRelationship,
					Data: ownershipByFilesMetadata{
						Files: []string{
							"/another/path",
						},
					},
				}
				return []pkg.Package{parent, child}, []artifact.Relationship{relationship}
			},
		},
		{
			name: "ignore-empty-path",
			setup: func(t testing.TB) ([]pkg.Package, []artifact.Relationship) {
				parent := pkg.Package{
					Locations: file.NewLocationSet(
						file.NewVirtualLocation("/a/path", "/some/other/path"),
						file.NewVirtualLocation("/b/path", "/bee/path"),
					),
					Type: pkg.RpmPkg,
					Metadata: pkg.RpmDBEntry{
						Files: []pkg.RpmFileRecord{
							{Path: "/owning/path/1"},
							{Path: "/owning/path/2"},
							{Path: ""},
						},
					},
				}

				parent.SetID()

				child := pkg.Package{
					Locations: file.NewLocationSet(
						file.NewVirtualLocation("/c/path", "/another/path"),
						file.NewLocation("/d/path"),
					),
					Type: pkg.NpmPkg,
				}

				child.SetID()

				return []pkg.Package{parent, child}, nil
			},
		},
		{
			// a CPAN distribution owns whatever its .packlist recorded, which is how a distribution that
			// installed a binary or a shared object is related to the package cataloged from it
			name: "cpan-distribution-owns-packlist-paths",
			setup: func(t testing.TB) ([]pkg.Package, []artifact.Relationship) {
				parent := pkg.Package{
					Locations: file.NewLocationSet(
						file.NewLocation("/usr/local/lib/perl5/site_perl/5.40.4/x86_64-linux/auto/Net/SSLeay/.packlist"),
					),
					Type: pkg.CpanPkg,
					Metadata: pkg.CpanDistribution{
						MainModule: "Net::SSLeay",
						Files: []string{
							"/usr/local/lib/perl5/site_perl/5.40.4/x86_64-linux/Net/SSLeay.pm",
							"/usr/local/lib/perl5/site_perl/5.40.4/x86_64-linux/auto/Net/SSLeay/SSLeay.so",
						},
					},
				}
				parent.SetID()

				child := pkg.Package{
					Locations: file.NewLocationSet(
						file.NewLocation("/usr/local/lib/perl5/site_perl/5.40.4/x86_64-linux/auto/Net/SSLeay/SSLeay.so"),
					),
					Type: pkg.BinaryPkg,
				}
				child.SetID()

				return []pkg.Package{parent, child}, []artifact.Relationship{
					{
						From: parent,
						To:   child,
						Type: artifact.OwnershipByFileOverlapRelationship,
						Data: ownershipByFilesMetadata{
							Files: []string{"/usr/local/lib/perl5/site_perl/5.40.4/x86_64-linux/auto/Net/SSLeay/SSLeay.so"},
						},
					},
				}
			},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			pkgs, expectedRelations := test.setup(t)
			c := pkg.NewCollection(pkgs...)
			relationships := byFileOwnershipOverlap(test.resolver, c)

			require.Len(t, relationships, len(expectedRelations))
			for idx, expectedRelationship := range expectedRelations {
				actualRelationship := relationships[idx]
				if d := cmp.Diff(expectedRelationship, actualRelationship, cmptest.DefaultOptions()...); d != "" {
					t.Errorf("unexpected relationship (-want, +got): %s", d)
				}
			}
		})
	}
}
func TestOwnershipByFilesRelationship_nestedArchives(t *testing.T) {
	const archivePath = "/opt/bundle.tar.gz"
	owner := pkg.Package{
		Name: "app",
		Type: pkg.ApkPkg,
		Metadata: pkg.ApkDBEntry{
			Files: []pkg.ApkFileRecord{{Path: archivePath}},
		},
	}
	owner.SetID()

	for _, tc := range []struct {
		name      string
		pkgType   pkg.Type
		locations []file.Coordinates
		wantOwned bool
	}{
		{
			name:    "nested jar",
			pkgType: pkg.JavaPkg,
			locations: []file.Coordinates{{
				RealPath: archivePath, FullPath: archivePath + "!/lib/dep.jar",
			}},
			wantOwned: true,
		},
		{
			name:    "multiple evidence locations inside deeply nested jar",
			pkgType: pkg.JavaPkg,
			locations: []file.Coordinates{
				{RealPath: archivePath, FullPath: archivePath + "!/lib/dep.jar!/lib/inner.jar"},
				{RealPath: archivePath, FullPath: archivePath + "!/lib/dep.jar!/lib/inner.jar!/META-INF/MANIFEST.MF"},
			},
			wantOwned: true,
		},
		{
			name:    "JavaScript package inside nested ZIP",
			pkgType: pkg.NpmPkg,
			locations: []file.Coordinates{{
				RealPath: archivePath, FullPath: archivePath + "!/app.zip!/node_modules/dep/package.json",
			}},
			wantOwned: true,
		},
		{
			name:    "installed Python package with multiple evidence files",
			pkgType: pkg.PythonPkg,
			locations: []file.Coordinates{
				{RealPath: archivePath, FullPath: archivePath + "!/dep.dist-info/METADATA"},
				{RealPath: archivePath, FullPath: archivePath + "!/dep.dist-info/RECORD"},
			},
			wantOwned: true,
		},
		{
			name:    "same entry in another archive",
			pkgType: pkg.NpmPkg,
			locations: []file.Coordinates{{
				RealPath: "/opt/other.tar.gz", FullPath: "/opt/other.tar.gz!/app.zip!/node_modules/dep/package.json",
			}},
		},
		{
			name:      "archive path is not a directory prefix",
			pkgType:   pkg.JavaPkg,
			locations: []file.Coordinates{{RealPath: archivePath + "/lib/dep.jar"}},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			child := pkg.Package{Name: "dep", Type: tc.pkgType, Locations: file.NewLocationSet()}
			for _, coordinates := range tc.locations {
				child.Locations.Add(file.NewLocationFromCoordinates(coordinates))
			}
			child.SetID()
			relations := byFileOwnershipOverlap(nil, pkg.NewCollection(owner, child))
			if !tc.wantOwned {
				require.Empty(t, relations)
				return
			}
			require.Len(t, relations, 1)
			require.Equal(t, owner.ID(), relations[0].From.ID())
			require.Equal(t, child.ID(), relations[0].To.ID())
			require.Equal(t, artifact.OwnershipByFileOverlapRelationship, relations[0].Type)
			require.Equal(t, ownershipByFilesMetadata{Files: []string{archivePath}}, relations[0].Data)
		})
	}
}

func TestOwnershipByFilesRelationship_nestedArchiveSymlink(t *testing.T) {
	const realPath = "/usr/share/bundle.zip"
	const linkPath = "/opt/bundle.zip"
	owner := func(name, path string) pkg.Package {
		p := pkg.Package{Name: name, Type: pkg.DebPkg, Metadata: pkg.DpkgDBEntry{
			Files: []pkg.DpkgFileRecord{{Path: path}},
		}}
		p.SetID()
		return p
	}
	linkOwner := owner("link-owner", linkPath)
	realOwner := owner("real-owner", realPath)
	child := pkg.Package{
		Name: "dep", Type: pkg.NpmPkg,
		Locations: file.NewLocationSet(file.NewLocationFromCoordinates(file.Coordinates{
			RealPath: realPath, FullPath: realPath + "!/node_modules/dep/package.json",
		})),
	}
	child.SetID()
	resolver := mockFR{translate: map[string]string{linkPath: realPath}}

	for _, hasRealOwner := range []bool{false, true} {
		name := "symlink owner owns nested package"
		pkgs := []pkg.Package{linkOwner, child}
		wantOwner := linkOwner
		if hasRealOwner {
			name = "direct owner takes precedence over symlink owner"
			pkgs = append(pkgs, realOwner)
			wantOwner = realOwner
		}
		t.Run(name, func(t *testing.T) {
			relations := byFileOwnershipOverlap(resolver, pkg.NewCollection(pkgs...))
			require.Len(t, relations, 1)
			require.Equal(t, wantOwner.ID(), relations[0].From.ID())
			require.Equal(t, child.ID(), relations[0].To.ID())
			require.Equal(t, ownershipByFilesMetadata{Files: []string{realPath}}, relations[0].Data)
		})
	}
}
