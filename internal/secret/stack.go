// Copyright (C) 2021 io finnet group, inc.
// SPDX-License-Identifier: AGPL-3.0-or-later
// Full license text available in LICENSE file in repository root.

package secret

// stackScrubBytes is how much stack ScrubStack overwrites. The deepest library calls made on a
// private key, the secp256k1 and edwards25519 base-point multiplications behind the public keys,
// use about 1.5 KiB of stack below their caller. The buffer is kept small on purpose: a frame
// that does not fit in the goroutine's current stack makes the runtime grow the stack, which
// copies it and releases the old one, dead frames and all, without clearing it.
const stackScrubBytes = 2 << 10

// ScrubStack overwrites the stack memory below the caller's frame. Call it right after a library
// call that copied a private key into its own stack frames (the secp256k1 and edwards25519
// libraries do, to compute a public key), so those dead frames do not keep the key until the
// stack is reused.
//
// This is best effort and the guarantees are weak. It overwrites only memory that this
// goroutine's next calls would reuse, and only stackScrubBytes of it, which may be less than the
// library used. Whenever the runtime moves the goroutine's stack, the old copy is released without
// being cleared and is out of reach; that includes a move during the library call and one caused
// by ScrubStack's own frame. Registers and anything the library put on the heap are not touched.
//
//go:noinline
func ScrubStack() {
	var buf [stackScrubBytes]byte
	scrub(&buf)
}

// scrub clears *b. It is a separate function that is never inlined and takes a pointer, so the
// compiler has to treat the writes to the caller's array as observable and cannot drop them.
//
//go:noinline
func scrub(b *[stackScrubBytes]byte) {
	clear(b[:])
}
