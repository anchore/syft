package internal

import (
	"bytes"
	"math/bits"
	"regexp"
	"regexp/syntax"
	"slices"
	"unicode"
	"unicode/utf8"
)

// byteSet flags the bytes that are in the set.
type byteSet [256]bool

// submatchFinder returns the same result as regexp.FindSubmatch, but only runs the regular expression on the parts of
// the data that could hold a match. Running it over all of a large binary takes seconds, while looking for a few bytes
// that every match must have takes milliseconds.
type submatchFinder struct {
	re *regexp.Regexp

	// needle is a run of consecutive bytes that every match has, as the bytes that are allowed at each position.
	needle []byteSet

	// anchor is the longest fixed string in the needle, which starts at the given index of the needle.
	anchor    []byte
	anchorIdx int

	// alphabet has all bytes that can be a part of a match.
	alphabet byteSet
}

func newSubmatchFinder(re *regexp.Regexp) *submatchFinder {
	f := &submatchFinder{re: re}
	parsed, err := syntax.Parse(re.String(), syntax.Perl)
	if err != nil {
		// without a needle and with all bytes in the alphabet the expression is run on all of the data
		f.alphabet.add(0, unicode.MaxRune)
		return f
	}

	f.alphabet.addAllFrom(parsed)
	f.needle = findNeedle(parsed)

	var fixed []byte
	for i, set := range f.needle {
		if set.size() > 1 {
			fixed = nil
			continue
		}
		fixed = append(fixed, byte(slices.Index(set[:], true)))
		if len(fixed) > len(f.anchor) {
			f.anchor, f.anchorIdx = fixed, i+1-len(fixed)
		}
	}
	return f
}

func (f *submatchFinder) find(data []byte) [][]byte {
	for start := 0; start <= len(data); {
		idx := f.nextNeedle(data[start:])
		if idx < 0 {
			return nil
		}

		// a match with this needle can't go past the closest bytes on each side that are not in the alphabet
		from, to := start+idx, start+idx+len(f.needle)
		for from > start && f.alphabet[data[from-1]] {
			from--
		}
		for to < len(data) && f.alphabet[data[to]] {
			to++
		}
		if match := f.re.FindSubmatch(data[from:to]); match != nil {
			return match
		}
		start = to + 1
	}
	return nil
}

// nextNeedle returns the index of the first needle in the data, or -1 if there is none.
func (f *submatchFinder) nextNeedle(data []byte) int {
	for from := f.anchorIdx; from <= len(data); from++ {
		idx := bytes.Index(data[from:], f.anchor)
		if idx < 0 {
			break
		}
		from += idx
		if f.hasNeedle(data[from-f.anchorIdx:]) {
			return from - f.anchorIdx
		}
	}
	return -1
}

// hasNeedle returns true if the data starts with the needle.
func (f *submatchFinder) hasNeedle(data []byte) bool {
	if len(data) < len(f.needle) {
		return false
	}
	for i := range f.needle {
		if !f.needle[i][data[i]] {
			return false
		}
	}
	return true
}

// findNeedle returns the most selective run of consecutive bytes that every match of the expression has.
func findNeedle(re *syntax.Regexp) (needle []byteSet) {
	var run []byteSet
	var score, bestScore int

	add := func(set byteSet) {
		run = append(run, set)
		score += 8 - bits.Len(uint(set.size()-1)) // the smaller the set, the more selective it is
		if score > bestScore {
			needle, bestScore = run, score
		}
	}
	end := func() {
		run, score = nil, 0
	}

	var walk func(*syntax.Regexp)
	walk = func(n *syntax.Regexp) {
		switch {
		case n.Op == syntax.OpConcat || n.Op == syntax.OpCapture:
			for _, sub := range n.Sub {
				walk(sub)
			}
		case n.Op == syntax.OpPlus || (n.Op == syntax.OpRepeat && n.Min > 0):
			// the first repetition comes right after what is before it, the last one right before what is after it
			walk(n.Sub[0])
			end()
			walk(n.Sub[0])
		case n.Op == syntax.OpLiteral && n.Flags&syntax.FoldCase == 0:
			for _, r := range n.Rune {
				if r == utf8.RuneError { // also matches any invalid byte
					end()
					continue
				}
				for _, b := range utf8.AppendRune(nil, r) {
					var set byteSet
					set[b] = true
					add(set)
				}
			}
		case n.Op == syntax.OpCharClass && len(n.Rune) > 0 && n.Rune[len(n.Rune)-1] < utf8.RuneSelf:
			var set byteSet
			set.add(n.Rune...)
			add(set)
		default:
			end()
		}
	}
	walk(re)
	return needle
}

// addAllFrom adds all bytes that can be a part of a match of the expression.
func (s *byteSet) addAllFrom(re *syntax.Regexp) {
	switch re.Op {
	case syntax.OpBeginLine, syntax.OpEndLine, syntax.OpBeginText, syntax.OpEndText, syntax.OpWordBoundary, syntax.OpNoWordBoundary:
		// these depend on the bytes around the match, so the expression has to be run on all of the data
		s.add(0, unicode.MaxRune)
	case syntax.OpAnyChar:
		s.add(0, unicode.MaxRune)
	case syntax.OpAnyCharNotNL:
		s.add(0, '\n'-1, '\n'+1, unicode.MaxRune)
	case syntax.OpCharClass:
		s.add(re.Rune...)
	case syntax.OpLiteral:
		for _, r := range re.Rune {
			s.add(r, r)
			if re.Flags&syntax.FoldCase != 0 {
				for fold := unicode.SimpleFold(r); fold != r; fold = unicode.SimpleFold(fold) {
					s.add(fold, fold)
				}
			}
		}
	}
	for _, sub := range re.Sub {
		s.addAllFrom(sub)
	}
}

// add adds the bytes of all runes in the given ranges (pairs of the first and last rune). The bytes that are not ASCII
// are only added all together, since they can be a part of many runes or of invalid UTF-8.
func (s *byteSet) add(ranges ...rune) {
	for i := 1; i < len(ranges); i += 2 {
		first, last := ranges[i-1], ranges[i]
		for r := first; r <= min(last, unicode.MaxASCII); r++ {
			s[r] = true
		}
		if last > unicode.MaxASCII {
			for b := utf8.RuneSelf; b < len(s); b++ {
				s[b] = true
			}
		}
	}
}

func (s *byteSet) size() (size int) {
	for _, in := range s {
		if in {
			size++
		}
	}
	return size
}
