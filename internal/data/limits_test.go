// Copyright (C) 2021 io finnet group, inc.
// SPDX-License-Identifier: AGPL-3.0-or-later
// Full license text available in LICENSE file in repository root.

package data

import (
	"bytes"
	"compress/flate"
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
