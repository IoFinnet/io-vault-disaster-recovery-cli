// Copyright (C) 2021 io finnet group, inc.
// SPDX-License-Identifier: AGPL-3.0-or-later
// Full license text available in LICENSE file in repository root.

package wif

import (
	"bytes"
	"testing"

	"github.com/stretchr/testify/require"
)

// wipedBuffer is a buffer passed to wipe, with a copy of its content taken just before.
type wipedBuffer struct {
	buf    []byte
	before []byte
}

func recordWipes(t *testing.T) *[]wipedBuffer {
	t.Helper()
	var got []wipedBuffer
	orig := wipe
	wipe = func(b []byte) {
		got = append(got, wipedBuffer{buf: b, before: bytes.Clone(b)})
		orig(b)
	}
	t.Cleanup(func() { wipe = orig })
	return &got
}

func allZero(b []byte) bool {
	for _, v := range b {
		if v != 0 {
			return false
		}
	}
	return true
}

// TestToBitcoinWIF_ClearsIntermediateBuffers checks that every buffer of the encoding is cleared
// (the payload, the checksummed copy, the first hash, the base-58 digits and the WIF text), that
// the key bytes were in the buffers that were cleared, and that the caller's key is untouched.
func TestToBitcoinWIF_ClearsIntermediateBuffers(t *testing.T) {
	key := bytes.Repeat([]byte{0x5a}, 32)
	key[0] = 0x01
	wiped := recordWipes(t)

	got := ToBitcoinWIF(key, false, true)

	require.Equal(t, referenceWIF(key, false, true), got)
	require.Equal(t, bytes.Repeat([]byte{0x5a}, 31), key[1:], "the caller's key was modified")
	require.Len(t, *wiped, 5, "payload, checksummed copy, hash, digits and the WIF text")
	var heldKey, heldWIF, heldPayload bool
	for _, w := range *wiped {
		require.True(t, allZero(w.buf), "a buffer was left uncleared")
		heldKey = heldKey || bytes.Contains(w.before, key)
		heldWIF = heldWIF || string(w.before) == got
		heldPayload = heldPayload || (len(w.before) == 34 && w.before[0] == 0x80 && bytes.Equal(w.before[1:33], key))
	}
	require.True(t, heldKey, "no cleared buffer held the key")
	require.True(t, heldPayload, "the versioned payload was not cleared")
	require.True(t, heldWIF, "the WIF text bytes were not cleared")
}
