// Copyright (C) 2021 io finnet group, inc.
// SPDX-License-Identifier: AGPL-3.0-or-later
// Full license text available in LICENSE file in repository root.

package data

import (
	"bytes"
	"compress/flate"
	"reflect"
	"strings"
	"testing"

	"github.com/IoFinnet/io-vault-disaster-recovery-cli/internal/limits"
	"github.com/stretchr/testify/require"
)

// A compressed ("V2") share that inflates past the cap is refused, not read into memory.
func TestInflateSaveDataJSON_RefusesBomb(t *testing.T) {
	var buf bytes.Buffer
	w, err := flate.NewWriterDict(&buf, flate.BestCompression, []byte(deflateCommonJSONDict))
	require.NoError(t, err)
	chunk := make([]byte, 1<<20)
	for i := 0; i < limits.MaxInflatedShareBytes/len(chunk)+1; i++ {
		_, err = w.Write(chunk)
		require.NoError(t, err)
	}
	require.NoError(t, w.Close())

	_, err = InflateSaveDataJSON(buf.Bytes())
	require.ErrorIs(t, err, limits.ErrExceeded)
}

// After inflating a share, the flate reader's window no longer holds any of it. Without the
// reset the window keeps the last 32 KiB inflated, which here is the whole share.
func TestInflate_ClearsReaderWindow(t *testing.T) {
	share := []byte(`{"Xi":` + strings.Repeat("1234567890", 1400) + `,"ShareID":1}`)
	var buf bytes.Buffer
	w, err := flate.NewWriterDict(&buf, flate.BestCompression, []byte(deflateCommonJSONDict))
	require.NoError(t, err)
	_, err = w.Write(share)
	require.NoError(t, err)
	require.NoError(t, w.Close())

	reader := flate.NewReaderDict(bytes.NewReader(buf.Bytes()), []byte(deflateCommonJSONDict))
	inflated, err := inflate(reader)
	require.NoError(t, err)
	require.Equal(t, share, inflated)

	// The window is unexported; reflect reads it. If compress/flate renames it, update this.
	hist := reflect.ValueOf(reader).Elem().FieldByName("dict").FieldByName("hist")
	require.True(t, hist.IsValid(), "compress/flate has no dict.hist field any more")
	window := hist.Bytes()
	require.Len(t, window, len(zeroWindow))
	require.Equal(t, zeroWindow, window, "the reader's window still holds inflated data")
}
