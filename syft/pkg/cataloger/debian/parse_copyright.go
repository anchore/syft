package debian

import (
	"io"
	"regexp"
	"sort"
	"strings"

	"github.com/scylladb/go-set/strset"

	"github.com/anchore/syft/internal"
	"github.com/anchore/syft/internal/log"
	"github.com/anchore/syft/internal/spdxlicense"
)

// For more information see: https://www.debian.org/doc/packaging-manuals/copyright-format/1.0/#license-syntax

var (
	licensePattern                 = regexp.MustCompile(`^License:(?P<license>.*)`)
	commonLicensePathPattern       = regexp.MustCompile(`/usr/share/common-licenses/(?P<license>[0-9A-Za-z_.\-]+)`)
	licenseAgreementHeadingPattern = regexp.MustCompile(`(?i)^\s*(?P<license>LICENSE AGREEMENT(?: FOR .+?)?)\s*$`)
	formatHeaderPattern            = regexp.MustCompile(`^Format:\s*https?://www\.debian\.org/doc/packaging-manuals/copyright-format/`)
)

// heading-detection states. Replaces licenseFirstSentenceAfterHeadingPattern,
// which only matched at the start of the file: a non-empty heading, a line
// of dashes, blank lines, then text up to the first period.
const (
	expectHeading = iota
	expectDashes
	skipBlanks
	captureLicense
	headingDone // matched or impossible — stop checking
)

func parseLicensesFromCopyright(reader io.Reader) []string {
	findings := strset.New()
	scanner := internal.NewLineScanner(reader)

	// per the DEP-5 spec, machine-readable copyright files MUST have a
	// Format field whose value is a URI for the specification. Only files
	// with this header should be parsed as machine-readable.
	// See: https://www.debian.org/doc/packaging-manuals/copyright-format/1.0/
	formatVerified := false
	headingState := expectHeading
	var licenseText strings.Builder

	for scanner.Scan() {
		line := scanner.Text()

		if !formatVerified {
			if strings.TrimSpace(line) == "" {
				continue
			}
			if !formatHeaderPattern.MatchString(line) {
				return nil
			}
			formatVerified = true
		}

		if synopsis, ok := internal.MatchNamedCaptureGroups(licensePattern, line)["license"]; ok {
			findings.Add(parseLicenseSynopsis(synopsis)...)
		}

		for _, p := range []*regexp.Regexp{commonLicensePathPattern, licenseAgreementHeadingPattern} {
			if value := findLicenseClause(p, line); value != "" {
				findings.Add(value)
			}
		}

		var found string
		headingState, found = advanceHeadingState(headingState, line, &licenseText)
		if found != "" {
			findings.Add(found)
		}
	}
	if err := scanner.Err(); err != nil {
		log.WithFields("error", err).Debug("failed to fully read debian copyright file")
	}

	if !formatVerified {
		return nil
	}

	results := findings.List()
	sort.Strings(results)

	return results
}

func advanceHeadingState(state int, line string, licenseText *strings.Builder) (int, string) {
	switch state {
	case expectHeading:
		if strings.TrimSpace(line) != "" {
			return expectDashes, ""
		}
		return headingDone, ""
	case expectDashes:
		trimmed := strings.TrimSpace(line)
		if len(trimmed) > 0 && strings.Trim(trimmed, "-") == "" {
			return skipBlanks, ""
		}
		return headingDone, ""
	case skipBlanks:
		if strings.TrimSpace(line) == "" {
			return state, ""
		}
		licenseText.WriteString(line)
		if value := extractUpToFirstPeriod(licenseText.String()); value != "" {
			return headingDone, value
		}
		return captureLicense, ""
	case captureLicense:
		licenseText.WriteString(" ")
		licenseText.WriteString(line)
		if value := extractUpToFirstPeriod(licenseText.String()); value != "" {
			return headingDone, value
		}
		return state, ""
	case headingDone:
	}
	return state, ""
}

// extractUpToFirstPeriod returns the license text up to the first period,
// processed through ensureIsSingleLicense, or "" if no period found yet.
func extractUpToFirstPeriod(s string) string {
	if idx := strings.Index(s, "."); idx >= 0 {
		return ensureIsSingleLicense(s[:idx+1])
	}
	return ""
}

func findLicenseClause(pattern *regexp.Regexp, line string) string {
	valueGroup := "license"
	matchesByGroup := internal.MatchNamedCaptureGroups(pattern, line)

	candidate, ok := matchesByGroup[valueGroup]
	if !ok {
		return ""
	}

	return ensureIsSingleLicense(candidate)
}

var multiLicenseExceptions = []string{
	"NVIDIA Software License Agreement",
}

func ensureIsSingleLicense(candidate string) (license string) {
	candidate = strings.TrimSpace(strings.ReplaceAll(candidate, "\n", " "))

	// Check for exceptions first
	for _, exception := range multiLicenseExceptions {
		if strings.Contains(candidate, exception) {
			return strings.TrimSuffix(candidate, ".")
		}
	}
	if strings.Contains(candidate, " or ") || strings.Contains(candidate, " and ") {
		// make sure this is not one of the license exceptions
		// this is a multi-license summary, ignore this as other recurrent license lines should cover this
		return
	}
	if candidate != "" && strings.ToLower(candidate) != "none" {
		// the license may be at the end of a sentence, clean . characters
		license = strings.TrimSuffix(candidate, ".")
	}
	return license
}

// dep5ExceptionIDs maps DEP-5 exception keywords ("with <keyword> exception") to SPDX exception IDs.
// Only keywords with a single, unambiguous SPDX counterpart are listed: the GPL OpenSSL exception,
// for example, has no generic SPDX ID, so such terms are kept as written.
var dep5ExceptionIDs = map[string]string{
	"font": "Font-exception-2.0",
}

// DEP-5 synopsis keywords; matched case-insensitively.
const (
	dep5And       = "and"
	dep5Or        = "or"
	dep5With      = "with"
	dep5Exception = "exception"
)

// dep5License is one license term of a DEP-5 synopsis: a short name with an optional exception keyword.
type dep5License struct {
	name      string
	exception string
}

func (l dep5License) String() string {
	if l.exception == "" {
		return l.name
	}
	return l.name + " " + dep5With + " " + l.exception + " " + dep5Exception
}

// spdx returns the term as an SPDX expression, if the short name (and exception, when present) are known.
func (l dep5License) spdx() (string, bool) {
	id, ok := spdxlicense.ID(l.name)
	if !ok {
		return "", false
	}
	if l.exception == "" {
		return id, true
	}
	exceptionID, ok := dep5ExceptionIDs[strings.ToLower(l.exception)]
	if !ok {
		return "", false
	}
	return id + " WITH " + exceptionID, true
}

// dep5Expression is a parsed DEP-5 synopsis in normal form: the outer slice is joined by "and"
// (groups split by ", and"), the middle by "or", the inner by "and" (which binds tighter than "or").
type dep5Expression [][][]dep5License

// parseLicenseSynopsis reads the first line of a License field as a DEP-5 license expression
// (see https://www.debian.org/doc/packaging-manuals/copyright-format/1.0/#license-syntax) and returns
// the license values to record. A lone word is kept as written. An expression whose terms all
// map to SPDX IDs becomes a single SPDX expression; otherwise each term becomes its own value, so no
// license is dropped. Text that does not follow the syntax (e.g. prose) yields nothing.
func parseLicenseSynopsis(synopsis string) []string {
	tokens := strings.Fields(strings.TrimSuffix(strings.TrimSpace(synopsis), "."))
	if len(tokens) == 1 {
		// a single word cannot be prose: keep it as written, as before
		if strings.EqualFold(tokens[0], "none") {
			return nil
		}
		return tokens
	}

	expr, ok := parseDEP5Expression(tokens)
	if !ok {
		return nil
	}

	var terms []dep5License
	for _, group := range expr {
		for _, alternative := range group {
			terms = append(terms, alternative...)
		}
	}

	if expression, ok := expr.spdx(); ok {
		return []string{expression}
	}

	values := make([]string, 0, len(terms))
	for _, t := range terms {
		values = append(values, t.String())
	}
	return values
}

func (e dep5Expression) spdx() (string, bool) {
	groups := make([]string, 0, len(e))
	for _, group := range e {
		alternatives := make([]string, 0, len(group))
		for _, alternative := range group {
			ids := make([]string, 0, len(alternative))
			for _, l := range alternative {
				id, ok := l.spdx()
				if !ok {
					return "", false
				}
				ids = append(ids, id)
			}
			alternatives = append(alternatives, strings.Join(ids, " AND "))
		}
		g := strings.Join(alternatives, " OR ")
		if len(e) > 1 && len(alternatives) > 1 {
			g = "(" + g + ")"
		}
		groups = append(groups, g)
	}
	return strings.Join(groups, " AND "), true
}

// parseDEP5Expression parses the whitespace-separated tokens of a License synopsis. It returns false
// unless the tokens strictly alternate between license terms and the operators "or" / "and".
func parseDEP5Expression(tokens []string) (dep5Expression, bool) {
	expr := dep5Expression{{{}}}
	for len(tokens) > 0 {
		term, rest, comma, ok := nextDEP5License(tokens)
		if !ok {
			return nil, false
		}
		group := expr[len(expr)-1]
		group[len(group)-1] = append(group[len(group)-1], term)
		if len(rest) == 0 {
			if comma {
				return nil, false
			}
			return expr, true
		}

		switch op := strings.ToLower(rest[0]); {
		case op == dep5And && comma:
			expr = append(expr, [][]dep5License{{}})
		case op == dep5And:
		case op == dep5Or:
			expr[len(expr)-1] = append(group, []dep5License{})
		default:
			return nil, false
		}
		tokens = rest[1:]
	}
	// the synopsis is empty or ends with an operator
	return nil, false
}

// nextDEP5License reads one license term ("<name>" or "<name> with <keyword> exception") from the
// start of tokens, and reports whether it was followed by a comma.
func nextDEP5License(tokens []string) (license dep5License, rest []string, comma bool, ok bool) {
	name, comma := strings.CutSuffix(tokens[0], ",")
	if !dep5ShortNamePattern.MatchString(name) || isDEP5Keyword(name) {
		return dep5License{}, nil, false, false
	}
	license.name = name
	rest = tokens[1:]

	if comma || len(rest) == 0 || !strings.EqualFold(rest[0], dep5With) {
		return license, rest, comma, true
	}

	// "with <keyword> exception": the keyword must be a single word
	if len(rest) < 3 || isDEP5Keyword(rest[1]) {
		return dep5License{}, nil, false, false
	}
	end, comma := strings.CutSuffix(rest[2], ",")
	if !strings.EqualFold(end, dep5Exception) {
		return dep5License{}, nil, false, false
	}
	license.exception = rest[1]
	return license, rest[3:], comma, true
}

// DEP-5 license short names may not contain spaces; this also keeps punctuation-led prose out.
var dep5ShortNamePattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9.+_~-]*$`)

func isDEP5Keyword(token string) bool {
	switch strings.ToLower(token) {
	case dep5And, dep5Or, dep5With, dep5Exception:
		return true
	}
	return false
}
