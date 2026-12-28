package internal

import (
	"fmt"
	"math/rand"
	"regexp"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestSubmatchFinder_SameAsRegexp(t *testing.T) {
	tests := []struct {
		pattern string
		// pieces are put together at random, along with random bytes, to get inputs that match or almost match
		pieces []string
	}{
		{
			pattern: `(?m)(?P<version>[0-9]+\.[0-9]+\.[0-9]+(-alpha[0-9]|-beta[0-9]|-rc[0-9])?)\x00\x00`,
			pieces:  []string{"1.2.3", "10.20.30-beta1", "-rc2", ".", "\x00", "\x00\x00"},
		},
		{
			pattern: `(?m)(\x00v?|\x{FFFD}.?)(?P<version>[0-9]+\.[0-9]+\.[0-9]+)\x00`,
			pieces:  []string{"\x00v", "\xff", "\xc3", "\uFFFD", "é", "1.2.3", "3.4", "\n", "\x00"},
		},
		{
			pattern: `\x00+(?P<version>[0-9]{2}\.[0-9]+\.[0-9]+\-[0-9]{6,})\x00+`,
			pieces:  []string{"\x00", "11.5.2", "1.5.2", "-", "123456", "-12345678"},
		},
		{
			pattern: `(?s)go1\.[0-9]+\x00+(?P<version>[0-9]+\.[0-9]+)\x00+.{1,20}\+DT`,
			pieces:  []string{"go1.9", "\x00", "\x002.3\x00", "\n", "+DT"},
		},
		{
			pattern: `(?m)\x00Version:\s+(?P<version>[0-9]+(?:\.[0-9]+){1,2})(?:\s|$)`,
			pieces:  []string{"\x00Version:", " ", "\n", "1", ".2", ".3"},
		},
		{
			pattern: `(?i)version[: ]+(?P<version>[0-9k]+)`,
			pieces:  []string{"version", "VER\u017fION", "Version:", " ", "7", "\u212a"},
		},
		{
			pattern: `(ab+){2,3}é{0,2}c`,
			pieces:  []string{"a", "b", "ab", "é", "\xc3", "\xa9", "c"},
		},
		{
			pattern: `^a+(b)`,
			pieces:  []string{"a", "b", "\n"},
		},
		{
			pattern: `\bfoo\b`,
			pieces:  []string{"foo", " ", "o", "."},
		},
		{
			pattern: `(a*)(b?)`,
			pieces:  []string{"a", "b"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.pattern, func(t *testing.T) {
			re := regexp.MustCompile(tt.pattern)
			finder := newSubmatchFinder(re)
			random := rand.New(rand.NewSource(1))

			var matches int
			for range 20000 {
				var input strings.Builder
				for range random.Intn(12) {
					if random.Intn(4) == 0 {
						input.WriteByte(byte(random.Intn(256)))
						continue
					}
					input.WriteString(tt.pieces[random.Intn(len(tt.pieces))])
				}

				data := []byte(input.String())
				want := re.FindSubmatch(data)
				require.Equal(t, want, finder.find(data), "input: %q", data)
				if want != nil {
					matches++
				}
			}
			assert.NotZero(t, matches, "no input matched the pattern")
		})
	}
}

func TestSubmatchFinder_Needle(t *testing.T) {
	const digit = "[0123456789]"

	tests := []struct {
		pattern string
		needle  string
		anchor  string
	}{
		{pattern: `(?P<version>[0-9]+\.[0-9]+)\x00+tcmalloc`, needle: "\x00tcmalloc", anchor: "\x00tcmalloc"},
		{pattern: `[0-9]+\.[0-9]+\x00`, needle: digit + "." + digit, anchor: "."},
		{pattern: `v[45]\.[0-9]`, needle: "v[45]." + digit, anchor: "v"},
		{pattern: `é+x`, needle: "éx", anchor: "éx"},
		{pattern: `(foo)?ba`, needle: "ba", anchor: "ba"},
		{pattern: `(foo|bar)`},
		{pattern: `(?i)foo`},
		{pattern: `\x{FFFD}`},
		{pattern: `a*`},
		{pattern: ``},
	}

	for _, tt := range tests {
		t.Run(tt.pattern, func(t *testing.T) {
			finder := newSubmatchFinder(regexp.MustCompile(tt.pattern))

			var needle string
			for _, set := range finder.needle {
				var allowed []byte
				for b, in := range set {
					if in {
						allowed = append(allowed, byte(b))
					}
				}
				if len(allowed) == 1 {
					needle += string(allowed)
				} else {
					needle += fmt.Sprintf("[%s]", allowed)
				}
			}
			assert.Equal(t, tt.needle, needle)
			assert.Equal(t, tt.anchor, string(finder.anchor))
		})
	}
}
