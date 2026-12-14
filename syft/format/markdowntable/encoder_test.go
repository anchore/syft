package markdowntable

import (
	"flag"
	"testing"

	"github.com/go-test/deep"

	"github.com/anchore/syft/syft/format/internal/testutil"
)

var updateSnapshot = flag.Bool("update-markdown-table", false, "update the *.golden files for markdown-table format")

func TestMarkdownTableEncoder(t *testing.T) {
	testutil.AssertEncoderAgainstGoldenSnapshot(t,
		testutil.EncoderSnapshotTestConfig{
			Subject:                     testutil.DirectoryInput(t, t.TempDir()),
			Format:                      NewFormatEncoder(),
			UpdateSnapshot:              *updateSnapshot,
			PersistRedactionsInSnapshot: true,
			IsJSON:                      false,
		},
	)
}

func Test_escapeCell(t *testing.T) {
	tests := []struct {
		name  string
		input string
		want  string
	}{
		{
			name:  "plain value is unchanged",
			input: "package-1",
			want:  "package-1",
		},
		{
			name:  "pipe is escaped so the row keeps its columns",
			input: "a|b",
			want:  `a\|b`,
		},
		{
			name:  "newline becomes a space",
			input: "a\nb",
			want:  "a b",
		},
		{
			name:  "surrounding spaces are trimmed",
			input: "  1.0.1 ",
			want:  "1.0.1",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := escapeCell(tt.input); got != tt.want {
				t.Errorf("escapeCell(%q) = %q, want %q", tt.input, got, tt.want)
			}
		})
	}
}

func Test_deduplicateRows(t *testing.T) {
	data := [][]string{
		{"1", "2", "3"},
		{"a", "b", "c"},
		{"1", "2", "3"},
		{"4", "5", "6"},
	}

	expected := [][]string{
		{"1", "2", "3"},
		{"a", "b", "c"},
		{"4", "5", "6"},
	}

	actual := deduplicateRows(data)

	if diffs := deep.Equal(expected, actual); len(diffs) > 0 {
		t.Errorf("found diffs!")
		for _, d := range diffs {
			t.Errorf("   diff: %+v", d)
		}
	}
}
