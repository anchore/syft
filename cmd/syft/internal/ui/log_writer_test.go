package ui

import (
	"fmt"
	"io"
	"os"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/anchore/go-logger"
	"github.com/anchore/syft/internal/log"
)

func Test_logWriter(t *testing.T) {
	w := newLogWriter()

	orig := log.Get()
	t.Cleanup(func() {
		log.Set(orig)
	})

	bl := &bufferLogger{}
	log.Set(bl)

	_, _ = w.Write([]byte("a\nvalue"))

	expected := []any{"[unexpected stdout] a", "[unexpected stdout] value"}
	require.Equal(t, expected, bl.values)

	bl.values = nil
	_, _ = w.Write([]byte("some"))
	_, _ = w.Write([]byte("thing"))

	expected = []any{"[unexpected stdout] some", "[unexpected stdout] thing"}
	require.Equal(t, expected, bl.values)
}

func Test_logWriter_Write(t *testing.T) {
	tests := []struct {
		name     string
		writes   []string
		expected [][]any // the lines logged by each write
	}{
		{
			name:     "multiple lines",
			writes:   []string{"A\nB\nC\n"},
			expected: [][]any{{"A", "B", "C"}},
		},
		{
			name:     "blank line between messages",
			writes:   []string{"A\n\nB\n"},
			expected: [][]any{{"A", "B"}},
		},
		{
			name:     "consecutive, leading, and trailing blank lines",
			writes:   []string{"\n\nA\n\n\n\nB\n\n"},
			expected: [][]any{{"A", "B"}},
		},
		{
			name:     "only blank lines",
			writes:   []string{"\n\n", "A\n"},
			expected: [][]any{nil, {"A"}},
		},
		{
			name:     "empty input",
			writes:   []string{"", "A\n"},
			expected: [][]any{nil, {"A"}},
		},
		{
			name:     "incomplete line after a blank line is logged immediately",
			writes:   []string{"A\n\nB", "C\n"},
			expected: [][]any{{"A", "B"}, {"C"}},
		},
		{
			name:     "newline written separately from its line is not a blank line",
			writes:   []string{"A", "\n", "B\n"},
			expected: [][]any{{"A"}, nil, {"B"}},
		},
		{
			name:     "blank line split across writes",
			writes:   []string{"A\n", "\nB\n"},
			expected: [][]any{{"A"}, {"B"}},
		},
		{
			name:     "blank lines do not delay output until a later write",
			writes:   []string{"A\n\nB\n\nC\n", "D\n"},
			expected: [][]any{{"A", "B", "C"}, {"D"}},
		},
		{
			name:     "line longer than the read buffer",
			writes:   []string{strings.Repeat("x", 10000) + "\n\nB\n"},
			expected: [][]any{{strings.Repeat("x", 10000), "B"}},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			bl := captureLog(t)
			w := newLogWriter()

			for i, data := range tt.writes {
				bl.values = nil

				n, err := w.Write([]byte(data))
				require.NoError(t, err)
				require.Equal(t, len(data), n)
				require.Equal(t, withStdoutPrefix(tt.expected[i]), bl.values)
			}
		})
	}
}

func Test_logWriter_captureBlankLines(t *testing.T) {
	bl := captureLog(t)

	stdout := os.Stdout
	restore := capture(&stdout, newLogWriter(), defaultStdoutLogBufferSize)
	_, err := stdout.WriteString("A\n\nB\n")
	require.NoError(t, err)
	restore()

	// nothing is written after the blank line, so anything left in the writer would be lost
	require.Equal(t, withStdoutPrefix([]any{"A", "B"}), bl.values)
}

func captureLog(t *testing.T) *bufferLogger {
	t.Helper()

	orig := log.Get()
	t.Cleanup(func() {
		log.Set(orig)
	})

	bl := &bufferLogger{}
	log.Set(bl)
	return bl
}

func withStdoutPrefix(lines []any) []any {
	var out []any
	for _, line := range lines {
		out = append(out, fmt.Sprintf("[unexpected stdout] %s", line))
	}
	return out
}

type bufferLogger struct{ values []any }

func (l *bufferLogger) Tracef(_ string, _ ...any) {}

func (l *bufferLogger) Debugf(_ string, _ ...any) {}

func (l *bufferLogger) Infof(_ string, _ ...any) {}

func (l *bufferLogger) Warnf(_ string, _ ...any) {}

func (l *bufferLogger) Errorf(_ string, _ ...any) {}

func (l *bufferLogger) Trace(vals ...any) {
	l.values = append(l.values, vals...)
}

func (l *bufferLogger) Debug(_ ...any) {}

func (l *bufferLogger) Info(_ ...any) {}

func (l *bufferLogger) Warn(vals ...any) {
	l.values = append(l.values, vals...)
}

func (l *bufferLogger) Error(_ ...any) {}

func (l *bufferLogger) WithFields(_ ...any) logger.MessageLogger { return l }

func (l *bufferLogger) Nested(_ ...any) logger.Logger { return l }

func (l *bufferLogger) SetOutput(_ io.Writer) {}

func (l *bufferLogger) GetOutput() io.Writer { return nil }
