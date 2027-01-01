package ui

import (
	"bufio"
	"bytes"
	"io"
	"strings"

	"github.com/anchore/syft/internal/log"
)

func newLogWriter() io.Writer {
	l := logWriter{}
	l.r = bufio.NewReader(&l.buf)
	return &l
}

type logWriter struct {
	buf bytes.Buffer
	r   *bufio.Reader
}

// Write logs each line in data as a separate trace entry. An incomplete last line is logged right away instead of being
// held until the rest of it arrives. Blank lines are not logged: they carry no information, and since callers may split
// output anywhere, an empty line can also just be the end of a line that was already logged by the previous write.
func (l *logWriter) Write(data []byte) (int, error) {
	l.buf.Write(data)
	for {
		s, err := l.r.ReadString('\n')
		s = strings.TrimRight(s, "\n")
		if s != "" {
			log.Trace("[unexpected stdout] " + s)
		}
		if err != nil {
			// reading from the in-memory buffer only fails with io.EOF, which means all of data has been processed
			return len(data), nil
		}
	}
}
