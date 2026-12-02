// Package promtext implements a minimal Prometheus text-format writer shared
// by the daemon and nylon-lb /metrics endpoints.
package promtext

import (
	"fmt"
	"io"
	"sort"
	"strconv"
	"strings"
)

type Writer struct {
	w    io.Writer
	seen map[string]struct{}
}

// New returns a Writer that emits Prometheus text format to w.
func New(w io.Writer) *Writer {
	return &Writer{w: w, seen: make(map[string]struct{})}
}

// escapeLabelValue applies the Prometheus text-format escapes for label
// values: backslash, double quote, and newline. Other bytes are literal.
func escapeLabelValue(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for i := range len(s) {
		switch s[i] {
		case '\\':
			b.WriteString(`\\`)
		case '"':
			b.WriteString(`\"`)
		case '\n':
			b.WriteString(`\n`)
		default:
			b.WriteByte(s[i])
		}
	}
	return b.String()
}

// escapeHelp applies the Prometheus text-format escapes for HELP text:
// backslash and newline. Quotes are literal.
func escapeHelp(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for i := range len(s) {
		switch s[i] {
		case '\\':
			b.WriteString(`\\`)
		case '\n':
			b.WriteString(`\n`)
		default:
			b.WriteByte(s[i])
		}
	}
	return b.String()
}

// Metric writes one sample; HELP/TYPE lines are emitted once per name.
func (m *Writer) Metric(name, help, metricType string, labels map[string]string, value float64) {
	if _, ok := m.seen[name]; !ok {
		_, _ = fmt.Fprintf(m.w, "# HELP %s %s\n# TYPE %s %s\n", name, escapeHelp(help), name, metricType)
		m.seen[name] = struct{}{}
	}
	_, _ = io.WriteString(m.w, name)
	if len(labels) != 0 {
		keys := make([]string, 0, len(labels))
		for key := range labels {
			keys = append(keys, key)
		}
		sort.Strings(keys)
		_, _ = io.WriteString(m.w, "{")
		for i, key := range keys {
			if i != 0 {
				_, _ = io.WriteString(m.w, ",")
			}
			_, _ = fmt.Fprintf(m.w, `%s="%s"`, key, escapeLabelValue(labels[key]))
		}
		_, _ = io.WriteString(m.w, "}")
	}
	_, _ = fmt.Fprintf(m.w, " %s\n", strconv.FormatFloat(value, 'f', -1, 64))
}
