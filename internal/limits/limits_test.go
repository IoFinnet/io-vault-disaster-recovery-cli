// Copyright (C) 2021 io finnet group, inc.
// SPDX-License-Identifier: AGPL-3.0-or-later
// Full license text available in LICENSE file in repository root.

package limits

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestCheckJSONDepth(t *testing.T) {
	deep := strings.Repeat("[", MaxJSONDepth+1) + strings.Repeat("]", MaxJSONDepth+1)
	err := CheckJSONDepth([]byte(deep), "test")
	require.ErrorIs(t, err, ErrExceeded)
	require.Contains(t, err.Error(), "64 levels")

	ok := strings.Repeat(`{"a":`, MaxJSONDepth) + "1" + strings.Repeat("}", MaxJSONDepth)
	require.NoError(t, CheckJSONDepth([]byte(ok), "test"))

	// Brackets inside strings, escaped quotes included, do not count.
	inString := `{"a":"` + strings.Repeat(`[{\"`, 200) + `"}`
	require.NoError(t, CheckJSONDepth([]byte(inString), "test"))
}

func TestReadFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "f")
	require.NoError(t, os.WriteFile(path, bytes.Repeat([]byte("a"), 100), 0o600))

	data, err := ReadFile(path, 100, "file")
	require.NoError(t, err)
	require.Len(t, data, 100)

	_, err = ReadFile(path, 99, "file `f`")
	require.True(t, errors.Is(err, ErrExceeded))
	require.Contains(t, err.Error(), "file `f` is over the 99 bytes limit")

	_, err = ReadAll(bytes.NewReader(make([]byte, 2*1024)), 1024, "upload")
	require.ErrorContains(t, err, "1 KiB limit")
}

func TestEntryReadLimit(t *testing.T) {
	require.Equal(t, int64(MinEntryAllowanceBytes), EntryReadLimit(0))
	require.Equal(t, int64(1024*1024)*MaxCompressionRatio, EntryReadLimit(1024*1024))
	require.Equal(t, int64(MaxZipUncompressedBytes), EntryReadLimit(1<<62))
}

func TestFormatBytes(t *testing.T) {
	require.Equal(t, "4 GiB", FormatBytes(MaxTotalInputBytes))
	require.Equal(t, "64 MiB", FormatBytes(MaxDRFileBytes))
	require.Equal(t, "64 KiB", FormatBytes(MaxPEMBytes))
	require.Equal(t, "1000 bytes", FormatBytes(1000))
}
