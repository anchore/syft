package relationship

import (
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/anchore/syft/syft/artifact"
	"github.com/anchore/syft/syft/pkg"
)

func TestExcludeByFileOwnershipOverlap(t *testing.T) {
	packageA := pkg.Package{Name: "package-a", Type: pkg.ApkPkg}
	packageB := pkg.Package{Name: "package-b", Type: pkg.BinaryPkg, Metadata: pkg.JavaVMInstallation{}}
	packageC := pkg.Package{Name: "package-c", Type: pkg.BinaryPkg, Metadata: pkg.ELFBinaryPackageNoteJSONPayload{Type: "rpm"}}
	packageD := pkg.Package{Name: "package-d", Type: pkg.BitnamiPkg}
	for _, p := range []*pkg.Package{&packageA, &packageB, &packageC, &packageD} {
		p.SetID()
	}

	tests := []struct {
		name          string
		relationship  artifact.Relationship
		packages      *pkg.Collection
		shouldExclude bool
	}{
		{
			// prove that OS -> bin exclusions are wired
			name: "exclusions from os -> elf binary (as RPM)",
			relationship: artifact.Relationship{
				Type: artifact.OwnershipByFileOverlapRelationship,
				From: packageA, // OS
				To:   packageC, // ELF binary
			},
			packages:      pkg.NewCollection(packageA, packageC),
			shouldExclude: true,
		},
		{
			// prove that bin -> JVM exclusions are wired
			name: "exclusions from binary -> binary with JVM metadata",
			relationship: artifact.Relationship{
				Type: artifact.OwnershipByFileOverlapRelationship,
				From: packageB, // binary with JVM metadata
				To:   packageC, // binary
			},
			packages:      pkg.NewCollection(packageC, packageB),
			shouldExclude: true,
		},
		{
			// prove that Bitnami -> bin exclusions are wired
			name: "exclusions from bitnami -> binary",
			relationship: artifact.Relationship{
				Type: artifact.OwnershipByFileOverlapRelationship,
				From: packageD, // Bitnami
				To:   packageC, // ELF binary
			},
			packages:      pkg.NewCollection(packageD, packageC),
			shouldExclude: true,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			actualExclude := excludeByFileOwnershipOverlap(test.relationship, test.packages)
			didExclude := actualExclude != ""
			if !didExclude && test.shouldExclude {
				t.Errorf("expected to exclude relationship %+v", test.relationship)
			}
		})

	}
}

func TestIdentifyOverlappingOSRelationship(t *testing.T) {
	packageA := pkg.Package{Name: "package-a", Type: pkg.ApkPkg} // OS package
	packageB := pkg.Package{Name: "package-b", Type: pkg.BinaryPkg}
	packageC := pkg.Package{Name: "package-c", Type: pkg.BinaryPkg, Metadata: pkg.BinarySignature{}}
	packageD := pkg.Package{Name: "package-d", Type: pkg.PythonPkg} // Language package
	packageE := pkg.Package{Name: "package-e", Type: pkg.BinaryPkg, Metadata: pkg.ELFBinaryPackageNoteJSONPayload{}}

	for _, p := range []*pkg.Package{&packageA, &packageB, &packageC, &packageD, &packageE} {
		p.SetID()
	}

	tests := []struct {
		name       string
		parent     *pkg.Package
		child      *pkg.Package
		expectedID artifact.ID
	}{
		{
			name:       "OS -> binary without metadata",
			parent:     &packageA,
			child:      &packageB,
			expectedID: packageB.ID(), // OS package to binary package, should return child ID
		},
		{
			name:       "OS -> binary with binary metadata",
			parent:     &packageA,
			child:      &packageC,
			expectedID: packageC.ID(), // OS package to binary package with binary metadata, should return child ID
		},
		{
			name:       "OS -> non-binary package",
			parent:     &packageA,
			child:      &packageD,
			expectedID: "", // OS package to non-binary package, no exclusion
		},
		{
			name:       "OS -> binary with ELF metadata",
			parent:     &packageA,
			child:      &packageE,
			expectedID: packageE.ID(), // OS package to binary package with ELF metadata, should return child ID
		},
		{
			name:       "non-OS parent",
			parent:     &packageD, // non-OS package
			child:      &packageC,
			expectedID: "", // non-OS parent, no exclusion
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			resultID := identifyOverlappingOSRelationship(tt.parent, tt.child)
			assert.Equal(t, tt.expectedID, resultID)
		})
	}
}

func TestExcludeLanguagePackageByFileOwnershipOverlap(t *testing.T) {
	debPkg := pkg.Package{Name: "python3-requests", Type: pkg.DebPkg}
	rpmPkg := pkg.Package{Name: "python3-urllib3", Type: pkg.RpmPkg}
	pyPkg := pkg.Package{Name: "requests", Type: pkg.PythonPkg, Metadata: pkg.PythonPackage{Name: "requests"}}
	binPkg := pkg.Package{Name: "python3", Type: pkg.BinaryPkg, Metadata: pkg.BinarySignature{}}
	otherOS := pkg.Package{Name: "libc6", Type: pkg.DebPkg}
	npmPkg := pkg.Package{Name: "lodash", Type: pkg.NpmPkg}

	for _, p := range []*pkg.Package{&debPkg, &rpmPkg, &pyPkg, &binPkg, &otherOS, &npmPkg} {
		p.SetID()
	}

	tests := []struct {
		name       string
		rel        artifact.Relationship
		packages   *pkg.Collection
		expectedID artifact.ID
	}{
		{
			name: "dpkg -> python egg-info package is excluded",
			rel: artifact.Relationship{
				Type: artifact.OwnershipByFileOverlapRelationship,
				From: debPkg,
				To:   pyPkg,
			},
			packages:   pkg.NewCollection(debPkg, pyPkg),
			expectedID: pyPkg.ID(),
		},
		{
			name: "rpm -> npm language package is excluded",
			rel: artifact.Relationship{
				Type: artifact.OwnershipByFileOverlapRelationship,
				From: rpmPkg,
				To:   npmPkg,
			},
			packages:   pkg.NewCollection(rpmPkg, npmPkg),
			expectedID: npmPkg.ID(),
		},
		{
			name: "OS -> binary package is left to binary exclusion setting",
			rel: artifact.Relationship{
				Type: artifact.OwnershipByFileOverlapRelationship,
				From: debPkg,
				To:   binPkg,
			},
			packages:   pkg.NewCollection(debPkg, binPkg),
			expectedID: "",
		},
		{
			name: "OS -> OS package is never excluded",
			rel: artifact.Relationship{
				Type: artifact.OwnershipByFileOverlapRelationship,
				From: debPkg,
				To:   otherOS,
			},
			packages:   pkg.NewCollection(debPkg, otherOS),
			expectedID: "",
		},
		{
			name: "non-OS -> language package is not excluded",
			rel: artifact.Relationship{
				Type: artifact.OwnershipByFileOverlapRelationship,
				From: npmPkg,
				To:   pyPkg,
			},
			packages:   pkg.NewCollection(npmPkg, pyPkg),
			expectedID: "",
		},
		{
			name: "non-overlap relationship is ignored",
			rel: artifact.Relationship{
				Type: artifact.DependencyOfRelationship,
				From: debPkg,
				To:   pyPkg,
			},
			packages:   pkg.NewCollection(debPkg, pyPkg),
			expectedID: "",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := excludeLanguagePackageByFileOwnershipOverlap(tt.rel, tt.packages)
			assert.Equal(t, tt.expectedID, got)
		})
	}
}

func TestIdentifyOverlappingBitnamiRelationship(t *testing.T) {
	packageA := pkg.Package{Name: "package-a", Type: pkg.BitnamiPkg} // Bitnami package
	packageB := pkg.Package{Name: "package-b", Type: pkg.BinaryPkg}
	packageC := pkg.Package{Name: "package-c", Type: pkg.BinaryPkg, Metadata: pkg.BinarySignature{}}
	packageD := pkg.Package{Name: "package-d", Type: pkg.PythonPkg} // Language package
	packageE := pkg.Package{Name: "package-e", Type: pkg.BinaryPkg, Metadata: pkg.ELFBinaryPackageNoteJSONPayload{}}

	for _, p := range []*pkg.Package{&packageA, &packageB, &packageC, &packageD, &packageE} {
		p.SetID()
	}

	tests := []struct {
		name       string
		parent     *pkg.Package
		child      *pkg.Package
		expectedID artifact.ID
	}{
		{
			name:       "Bitnami -> binary without metadata",
			parent:     &packageA,
			child:      &packageB,
			expectedID: packageB.ID(), // Bitnami package to binary package, should return child ID
		},
		{
			name:       "Bitnami -> binary with binary metadata",
			parent:     &packageA,
			child:      &packageC,
			expectedID: packageC.ID(), // Bitnami package to binary package with binary metadata, should return child ID
		},
		{
			name:       "Bitnami -> non-binary package",
			parent:     &packageA,
			child:      &packageD,
			expectedID: "", // Bitnami package to non-binary package, no exclusion
		},
		{
			name:       "Bitnami -> binary with ELF metadata",
			parent:     &packageA,
			child:      &packageE,
			expectedID: packageE.ID(), // Bitnami package to binary package with ELF metadata, should return child ID
		},
		{
			name:       "non-Bitnami parent",
			parent:     &packageD, // non-Bitnami package
			child:      &packageC,
			expectedID: "", // non-Bitnami parent, no exclusion
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			resultID := identifyOverlappingBitnamiRelationship(tt.parent, tt.child)
			assert.Equal(t, tt.expectedID, resultID)
		})
	}
}

func TestIdentifyOverlappingJVMRelationship(t *testing.T) {

	packageA := pkg.Package{Name: "package-a", Type: pkg.BinaryPkg}
	packageB := pkg.Package{Name: "package-b", Type: pkg.BinaryPkg, Metadata: pkg.BinarySignature{}}
	packageC := pkg.Package{Name: "package-c", Type: pkg.BinaryPkg, Metadata: pkg.JavaVMInstallation{}}
	packageD := pkg.Package{Name: "package-d", Type: pkg.PythonPkg}
	packageE := pkg.Package{Name: "package-e", Type: pkg.BinaryPkg}

	for _, p := range []*pkg.Package{&packageA, &packageB, &packageC, &packageD, &packageE} {
		p.SetID()
	}

	tests := []struct {
		name       string
		parent     *pkg.Package
		child      *pkg.Package
		expectedID artifact.ID
	}{
		{
			name:       "binary -> binary with JVM installation",
			parent:     &packageA,
			child:      &packageC,
			expectedID: packageA.ID(), // JVM found, return BinaryPkg ID
		},
		{
			name:       "binary -> binary with binary signature",
			parent:     &packageA,
			child:      &packageB,
			expectedID: "", // binary signatures only found, no exclusion
		},
		{
			name:       "binary -> python (non-binary child)",
			parent:     &packageA,
			child:      &packageD,
			expectedID: "", // non-binary child, no exclusion
		},
		{
			name:       "no JVM or signature in binary -> binary",
			parent:     &packageA,
			child:      &packageE,
			expectedID: "", // no JVM or binary signature, no exclusion
		},
		{
			name:       "non-binary parent",
			parent:     &packageD,
			child:      &packageC,
			expectedID: "", // non-binary parent, no exclusion
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			resultID := identifyOverlappingJVMRelationship(tt.parent, tt.child)
			assert.Equal(t, tt.expectedID, resultID)
		})
	}
}
