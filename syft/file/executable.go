package file

type (
	// ExecutableFormat represents the binary executable format type.
	ExecutableFormat string

	// RelocationReadOnly indicates the RELRO security protection level applied to an ELF binary.
	RelocationReadOnly string

	// ExecutableIdentifierKind identifies the type and source of an executable identifier.
	ExecutableIdentifierKind string
)

const (
	ELF   ExecutableFormat = "elf"   // Executable and Linkable Format used on Unix-like systems
	MachO ExecutableFormat = "macho" // Mach object file format used on macOS and iOS
	PE    ExecutableFormat = "pe"    // Portable Executable format used on Windows

	RelocationReadOnlyNone    RelocationReadOnly = "none"    // no RELRO protection
	RelocationReadOnlyPartial RelocationReadOnly = "partial" // partial RELRO protection
	RelocationReadOnlyFull    RelocationReadOnly = "full"    // full RELRO protection

	ELFGNUBuildID ExecutableIdentifierKind = "elf-gnu-build-id" // GNU build ID from an ELF .note.gnu.build-id note
	GoBuildID     ExecutableIdentifierKind = "go-build-id"      // build ID written by the go linker
)

// Executable contains metadata about binary files and their security features.
type Executable struct {
	// Format denotes either ELF, Mach-O, or PE
	Format ExecutableFormat `json:"format" yaml:"format" mapstructure:"format" cyclonedx:"format"`

	// HasExports indicates whether the binary exports symbols.
	HasExports bool `json:"hasExports" yaml:"hasExports" mapstructure:"hasExports" cyclonedx:"hasExports"`

	// HasEntrypoint indicates whether the binary has an entry point function.
	HasEntrypoint bool `json:"hasEntrypoint" yaml:"hasEntrypoint" mapstructure:"hasEntrypoint" cyclonedx:"hasEntrypoint"`

	// ImportedLibraries lists the shared libraries required by this executable.
	ImportedLibraries []string `json:"importedLibraries" yaml:"importedLibraries" mapstructure:"importedLibraries" cyclonedx:"importedLibraries"`

	// ELFSecurityFeatures contains ELF-specific security hardening information when Format is ELF.
	ELFSecurityFeatures *ELFSecurityFeatures `json:"elfSecurityFeatures,omitempty" yaml:"elfSecurityFeatures" mapstructure:"elfSecurityFeatures" cyclonedx:"elfSecurityFeatures"`

	// Identifiers lists self-declared build identifiers found in the binary (e.g. ELF GNU build IDs or Go build IDs).
	Identifiers []ExecutableIdentifier `json:"identifiers,omitempty" yaml:"identifiers" mapstructure:"identifiers" cyclonedx:"identifiers"`
}

// ExecutableIdentifier is a self-declared build identifier used to correlate a binary with its build or debug information.
// It can survive stripping; use file digests to verify content.
type ExecutableIdentifier struct {
	// Kind identifies the type and source of the identifier.
	Kind ExecutableIdentifierKind `json:"kind" yaml:"kind" mapstructure:"kind" cyclonedx:"kind"`

	// Value is the identifier in the conventional text form for its Kind (e.g. lowercase hex for an ELF GNU build ID).
	Value string `json:"value" yaml:"value" mapstructure:"value" cyclonedx:"value"`
}

// ELFSecurityFeatures captures security hardening and protection mechanisms in ELF binaries.
type ELFSecurityFeatures struct {
	// SymbolTableStripped indicates whether debugging symbols have been removed.
	SymbolTableStripped bool `json:"symbolTableStripped" yaml:"symbolTableStripped" mapstructure:"symbolTableStripped" cyclonedx:"symbolTableStripped"`

	// StackCanary indicates whether stack smashing protection is enabled.
	StackCanary *bool `json:"stackCanary,omitempty" yaml:"stackCanary" mapstructure:"stackCanary" cyclonedx:"stackCanary"`

	// NoExecutable indicates whether NX (no-execute) protection is enabled for the stack.
	NoExecutable bool `json:"nx" yaml:"nx" mapstructure:"nx" cyclonedx:"nx"`

	// RelocationReadOnly indicates the RELRO protection level.
	RelocationReadOnly RelocationReadOnly `json:"relRO" yaml:"relRO" mapstructure:"relRO" cyclonedx:"relRO"`

	// PositionIndependentExecutable indicates whether the binary is compiled as PIE.
	PositionIndependentExecutable bool `json:"pie" yaml:"pie" mapstructure:"pie" cyclonedx:"pie"`

	// DynamicSharedObject indicates whether the binary is a shared library.
	DynamicSharedObject bool `json:"dso" yaml:"dso" mapstructure:"dso" cyclonedx:"dso"`

	// LlvmSafeStack represents a compiler-based security mechanism that separates the stack into a safe stack for storing return addresses and other critical data, and an unsafe stack for everything else, to mitigate stack-based memory corruption errors
	// see https://clang.llvm.org/docs/SafeStack.html
	LlvmSafeStack *bool `json:"safeStack,omitempty" yaml:"safeStack" mapstructure:"safeStack" cyclonedx:"safeStack"`

	// ControlFlowIntegrity represents runtime checks to ensure a program's control flow adheres to the legal paths determined at compile time, thus protecting against various types of control-flow hijacking attacks
	// see https://clang.llvm.org/docs/ControlFlowIntegrity.html
	LlvmControlFlowIntegrity *bool `json:"cfi,omitempty" yaml:"cfi" mapstructure:"cfi" cyclonedx:"cfi"`

	// ClangFortifySource is a broad suite of extensions to libc aimed at catching misuses of common library functions
	// see https://android.googlesource.com/platform//bionic/+/d192dbecf0b2a371eb127c0871f77a9caf81c4d2/docs/clang_fortify_anatomy.md
	ClangFortifySource *bool `json:"fortify,omitempty" yaml:"fortify" mapstructure:"fortify" cyclonedx:"fortify"`

	//// Selfrando provides function order shuffling to defend against ROP and other types of code reuse
	//// see https://github.com/runsafesecurity/selfrando
	// Selfrando *bool `json:"selfrando,omitempty" yaml:"selfrando" mapstructure:"selfrando"`
}
