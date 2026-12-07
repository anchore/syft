package homebrew

import (
	"strings"
)

// maxLicenseStanzaLines bounds how many additional lines are consumed when a license stanza spans multiple lines.
const maxLicenseStanzaLines = 50

type licenseTokenKind int

const (
	licenseTokenString licenseTokenKind = iota
	licenseTokenKey
	licenseTokenSymbol
	licenseTokenPunct
)

type licenseToken struct {
	kind  licenseTokenKind
	value string
}

// licenseExpressionFromStanza converts the arguments of a Homebrew formula `license` stanza into an SPDX
// license expression. Besides a plain string, Homebrew supports a small Ruby DSL for compound licenses
// (see https://docs.brew.sh/License-Guidelines):
//
//	license "MIT"                                        -> MIT
//	license any_of: ["MIT", "Apache-2.0"]                -> MIT OR Apache-2.0
//	license all_of: ["MIT", any_of: ["0BSD", "Zlib"]]    -> MIT AND (0BSD OR Zlib)
//	license "Apache-2.0" => { with: "LLVM-exception" }   -> Apache-2.0 WITH LLVM-exception
//
// Symbols (e.g. :public_domain or :cannot_represent) and anything else that cannot be interpreted result in an
// empty string, so that no incorrect license value is reported.
func licenseExpressionFromStanza(stanza string) string {
	tokens, ok := tokenizeLicenseStanza(stanza)
	if !ok || len(tokens) == 0 {
		return ""
	}

	p := licenseStanzaParser{tokens: tokens}
	expr, _, ok := p.parseExpression()
	if !ok || p.pos != len(p.tokens) {
		return ""
	}
	return expr
}

func tokenizeLicenseStanza(s string) ([]licenseToken, bool) {
	var tokens []licenseToken
	for i := 0; i < len(s); {
		c := s[i]
		switch {
		case c == ' ' || c == '\t':
			i++
		case c == '#':
			// the rest of the line is a ruby comment
			return tokens, true
		case c == '"' || c == '\'':
			end := strings.IndexByte(s[i+1:], c)
			if end == -1 {
				return nil, false
			}
			tokens = append(tokens, licenseToken{kind: licenseTokenString, value: s[i+1 : i+1+end]})
			i += end + 2
		case c == '=' && i+1 < len(s) && s[i+1] == '>':
			tokens = append(tokens, licenseToken{kind: licenseTokenPunct, value: "=>"})
			i += 2
		case strings.IndexByte("[]{},()", c) != -1:
			tokens = append(tokens, licenseToken{kind: licenseTokenPunct, value: string(c)})
			i++
		case c == ':' && i+1 < len(s) && isIdentChar(s[i+1]):
			// a ruby symbol, e.g. :public_domain
			j := i + 1
			for j < len(s) && isIdentChar(s[j]) {
				j++
			}
			tokens = append(tokens, licenseToken{kind: licenseTokenSymbol, value: s[i+1 : j]})
			i = j
		case isIdentChar(c):
			// a hash key, e.g. any_of:
			j := i
			for j < len(s) && isIdentChar(s[j]) {
				j++
			}
			if j >= len(s) || s[j] != ':' {
				return nil, false
			}
			tokens = append(tokens, licenseToken{kind: licenseTokenKey, value: s[i:j]})
			i = j + 1
		default:
			return nil, false
		}
	}
	return tokens, true
}

func isIdentChar(c byte) bool {
	return c == '_' || ('a' <= c && c <= 'z') || ('A' <= c && c <= 'Z') || ('0' <= c && c <= '9')
}

type licenseStanzaParser struct {
	tokens []licenseToken
	pos    int
}

func (p *licenseStanzaParser) peek() (licenseToken, bool) {
	if p.pos >= len(p.tokens) {
		return licenseToken{}, false
	}
	return p.tokens[p.pos], true
}

func (p *licenseStanzaParser) acceptPunct(value string) bool {
	t, ok := p.peek()
	if !ok || t.kind != licenseTokenPunct || t.value != value {
		return false
	}
	p.pos++
	return true
}

// parseExpression parses a single license expression, returning the SPDX expression and whether it combines several
// licenses with OR/AND (in which case it needs to be parenthesized when nested in another expression).
func (p *licenseStanzaParser) parseExpression() (string, bool, bool) {
	// ruby allows the arguments to be wrapped in parentheses, e.g. license("MIT")
	if p.acceptPunct("(") {
		expr, compound, ok := p.parseExpression()
		if !ok || !p.acceptPunct(")") {
			return "", false, false
		}
		return expr, compound, true
	}

	t, ok := p.peek()
	if !ok {
		return "", false, false
	}

	switch t.kind {
	case licenseTokenString:
		p.pos++
		if t.value == "" {
			return "", false, false
		}
		if !p.acceptPunct("=>") {
			return t.value, false, true
		}
		// license "GPL-2.0-only" => { with: "Classpath-exception-2.0" }
		exception, ok := p.parseWithException()
		if !ok {
			return "", false, false
		}
		return t.value + " WITH " + exception, false, true
	case licenseTokenKey:
		var operator string
		switch t.value {
		case "any_of":
			operator = " OR "
		case "all_of":
			operator = " AND "
		default:
			return "", false, false
		}
		p.pos++
		items, ok := p.parseList()
		if !ok || len(items) == 0 {
			return "", false, false
		}
		if len(items) == 1 {
			return items[0].expr, items[0].compound, true
		}
		parts := make([]string, 0, len(items))
		for _, item := range items {
			if item.compound {
				parts = append(parts, "("+item.expr+")")
				continue
			}
			parts = append(parts, item.expr)
		}
		return strings.Join(parts, operator), true, true
	}

	return "", false, false
}

type licenseListItem struct {
	expr     string
	compound bool
}

// parseList parses a ruby array of license expressions, e.g. ["MIT", "Apache-2.0"]
func (p *licenseStanzaParser) parseList() ([]licenseListItem, bool) {
	if !p.acceptPunct("[") {
		return nil, false
	}
	var items []licenseListItem
	for {
		if p.acceptPunct("]") {
			return items, true
		}
		expr, compound, ok := p.parseExpression()
		if !ok {
			return nil, false
		}
		items = append(items, licenseListItem{expr: expr, compound: compound})
		if p.acceptPunct(",") {
			continue
		}
		if p.acceptPunct("]") {
			return items, true
		}
		return nil, false
	}
}

// parseWithException parses the hash describing a license exception, e.g. { with: "LLVM-exception" }
func (p *licenseStanzaParser) parseWithException() (string, bool) {
	if !p.acceptPunct("{") {
		return "", false
	}
	key, ok := p.peek()
	if !ok || key.kind != licenseTokenKey || key.value != "with" {
		return "", false
	}
	p.pos++
	value, ok := p.peek()
	if !ok || value.kind != licenseTokenString || value.value == "" {
		return "", false
	}
	p.pos++
	if !p.acceptPunct("}") {
		return "", false
	}
	return value.value, true
}

// bracketsBalanced reports whether every bracket, brace and parenthesis outside of string literals has been closed.
// The given value is expected to have comments removed already (see stripRubyComment).
func bracketsBalanced(s string) bool {
	depth := 0
	var quote byte
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case quote != 0:
			if c == quote {
				quote = 0
			}
		case c == '"' || c == '\'':
			quote = c
		case c == '[' || c == '{' || c == '(':
			depth++
		case c == ']' || c == '}' || c == ')':
			depth--
		}
	}
	return depth <= 0
}

// stripRubyComment removes a trailing ruby comment (anything after a # outside of a string literal) and surrounding
// whitespace from a single line.
func stripRubyComment(line string) string {
	var quote byte
	for i := 0; i < len(line); i++ {
		c := line[i]
		switch {
		case quote != 0:
			if c == quote {
				quote = 0
			}
		case c == '"' || c == '\'':
			quote = c
		case c == '#':
			return strings.TrimSpace(line[:i])
		}
	}
	return strings.TrimSpace(line)
}
