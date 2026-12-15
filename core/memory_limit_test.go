package core

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestParseCgroupMemoryMax(t *testing.T) {
	tests := []struct {
		name   string
		data   string
		want   int64
		wantOK bool
	}{
		{name: "numeric", data: "104857600\n", want: 104857600, wantOK: true},
		{name: "max", data: "max\n", wantOK: false},
		{name: "empty", data: "", wantOK: false},
		{name: "whitespace", data: " \n\t", wantOK: false},
		{name: "non-numeric", data: "12MiB\n", wantOK: false},
		{name: "zero", data: "0\n", wantOK: false},
		{name: "negative", data: "-1\n", wantOK: false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, ok := parseCgroupMemoryMax([]byte(tt.data))
			assert.Equal(t, tt.wantOK, ok)
			assert.Equal(t, tt.want, got)
		})
	}
}

func TestApplyMemoryLimit(t *testing.T) {
	dir := t.TempDir()
	write := func(name, content string) string {
		t.Helper()
		path := filepath.Join(dir, name)
		require.NoError(t, os.WriteFile(path, []byte(content), 0600))
		return path
	}

	noEnv := func(string) (string, bool) { return "", false }

	t.Run("finite file applies 80 percent", func(t *testing.T) {
		path := write("memory.max", "104857600\n")
		var set int64
		calls := 0
		limit, ok := applyMemoryLimit(path, noEnv, func(v int64) {
			set = v
			calls++
		})
		require.True(t, ok)
		assert.Equal(t, int64(80*1024*1024), limit)
		assert.Equal(t, limit, set)
		assert.Equal(t, 1, calls)
	})

	t.Run("floor for non-divisible value", func(t *testing.T) {
		path := write("floor.max", "7\n")
		var set int64
		limit, ok := applyMemoryLimit(path, noEnv, func(v int64) { set = v })
		require.True(t, ok)
		assert.Equal(t, int64(5), limit)
		assert.Equal(t, limit, set)
	})

	t.Run("no overflow for large value", func(t *testing.T) {
		path := write("large.max", "9223372036854775807\n")
		limit, ok := applyMemoryLimit(path, noEnv, func(int64) {})
		require.True(t, ok)
		assert.Equal(t, int64(9223372036854775807/5*4+9223372036854775807%5*4/5), limit)
		assert.Less(t, limit, int64(9223372036854775807))
	})

	for _, tc := range []struct {
		name string
		path func() string
	}{
		{name: "missing path", path: func() string { return filepath.Join(dir, "absent") }},
		{name: "max", path: func() string { return write("max.max", "max\n") }},
		{name: "invalid", path: func() string { return write("invalid.max", "not-a-number\n") }},
		{name: "zero", path: func() string { return write("zero.max", "0\n") }},
		{name: "one byte floors to zero", path: func() string { return write("one.max", "1\n") }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			called := false
			limit, ok := applyMemoryLimit(tc.path(), noEnv, func(int64) { called = true })
			assert.False(t, ok)
			assert.Zero(t, limit)
			assert.False(t, called)
		})
	}
}

func TestApplyMemoryLimitGOMEMLIMITPrecedence(t *testing.T) {
	path := filepath.Join(t.TempDir(), "memory.max")
	require.NoError(t, os.WriteFile(path, []byte("104857600\n"), 0600))

	for _, value := range []string{"80MiB", "", "off"} {
		t.Run("value "+value, func(t *testing.T) {
			lookup := func(key string) (string, bool) {
				require.Equal(t, "GOMEMLIMIT", key)
				return value, true
			}
			called := false
			limit, ok := applyMemoryLimit(path, lookup, func(int64) { called = true })
			assert.False(t, ok)
			assert.Zero(t, limit)
			assert.False(t, called)
		})
	}
}
