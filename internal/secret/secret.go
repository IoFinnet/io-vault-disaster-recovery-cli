// Copyright (C) 2021 io finnet group, inc.
// SPDX-License-Identifier: AGPL-3.0-or-later
// Full license text available in LICENSE file in repository root.

// Package secret overwrites key material the tool holds once it is no longer needed, and turns
// off core dumps for the process.
//
// Clearing is best effort. It reaches only the buffers this program owns: copies made by the Go
// runtime (a growing slice, a moved stack, a string conversion) or kept inside a library cannot
// be reached from here. The README's "Memory" section lists what stays behind.
package secret

import (
	"math/big"
	"runtime"
)

// Wipe overwrites b with zeros. A nil or empty slice is a no-op.
func Wipe(b []byte) {
	clear(b)
	// Keep b reachable until after the clear. This keeps the slice alive; it is not a documented
	// guarantee against dead-store elimination. Today's Go compiler does not remove a clear of
	// memory that outlives the call, and the tests check the bytes are zero.
	runtime.KeepAlive(b)
}

// WipeInt overwrites the words backing x, then sets x to zero. x.SetInt64(0) on its own only
// shortens the slice and leaves the old words in the backing array, which is why the words are
// cleared first, through the full capacity of the array. A nil x is a no-op.
func WipeInt(x *big.Int) {
	if x == nil {
		return
	}
	words := x.Bits()
	clear(words[:cap(words)])
	x.SetInt64(0)
	runtime.KeepAlive(words)
}
