// Copyright (C) 2021 io finnet group, inc.
// SPDX-License-Identifier: AGPL-3.0-or-later
// Full license text available in LICENSE file in repository root.

package limits

import (
	"bytes"
	"errors"
	"io"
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

// recordingReader serves src in reads of at most step bytes, then fails with err, or ends with
// io.EOF when err is nil. It keeps every buffer it was handed, which for ReadAllSecret is the
// reader's own buffer, so a test can check what was left in them.
type recordingReader struct {
	src    []byte
	step   int
	err    error
	handed [][]byte
	served int
}

func (r *recordingReader) Read(p []byte) (int, error) {
	r.handed = append(r.handed, p)
	if r.served == len(r.src) {
		if r.err != nil {
			return 0, r.err
		}
		return 0, io.EOF
	}
	n := copy(p[:min(len(p), r.step)], r.src[r.served:])
	r.served += n
	return n, nil
}

// requireAllZero fails unless every buffer the reader was handed is zero over its capacity.
func (r *recordingReader) requireAllZero(t *testing.T) {
	t.Helper()
	for i, p := range r.handed {
		p = p[:cap(p)]
		require.Equal(t, make([]byte, len(p)), p, "buffer %d still holds data", i)
	}
}

// ReadAllSecret returns what it read, and once the caller clears that, no buffer it outgrew on
// the way still holds any of it.
func TestReadAllSecret_ClearsOutgrownBuffers(t *testing.T) {
	src := bytes.Repeat([]byte("secret-share-bytes;"), 300) // several growths
	r := &recordingReader{src: src, step: 700}

	data, err := ReadAllSecret(r, 64*kiB, "share")
	require.NoError(t, err)
	require.Equal(t, src, data)
	require.Greater(t, len(r.handed), 3)

	clear(data)
	r.requireAllZero(t)
}

// On a read error, and when the input is over the limit, ReadAllSecret returns no data and
// clears what it had read.
func TestReadAllSecret_ClearsOnError(t *testing.T) {
	src := bytes.Repeat([]byte("secret-share-bytes;"), 100)

	failing := &recordingReader{src: src, step: 300, err: errors.New("read failed")}
	data, err := ReadAllSecret(failing, 64*kiB, "share")
	require.ErrorContains(t, err, "read failed")
	require.Nil(t, data)
	failing.requireAllZero(t)

	tooLong := &recordingReader{src: src, step: 300}
	data, err = ReadAllSecret(tooLong, int64(len(src)-1), "share")
	require.ErrorIs(t, err, ErrExceeded)
	require.Nil(t, data)
	tooLong.requireAllZero(t)

	data, err = ReadAllSecret(bytes.NewReader(src), int64(len(src)), "share")
	require.NoError(t, err)
	require.Equal(t, src, data)
}

func TestReadFileSecret(t *testing.T) {
	path := filepath.Join(t.TempDir(), "key.pem")
	require.NoError(t, os.WriteFile(path, bytes.Repeat([]byte("k"), 100), 0o600))

	data, err := ReadFileSecret(path, 100, "key")
	require.NoError(t, err)
	require.Len(t, data, 100)

	_, err = ReadFileSecret(path, 99, "key file `k`")
	require.ErrorIs(t, err, ErrExceeded)
	require.Contains(t, err.Error(), "key file `k` is over the 99 bytes limit")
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
