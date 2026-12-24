// Copyright (C) 2021 io finnet group, inc.
// SPDX-License-Identifier: AGPL-3.0-or-later
// Full license text available in LICENSE file in repository root.

package wif

import "crypto/sha256"

const base58Alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"

// b58encode encodes b in base 58, one '1' per leading zero byte (see
// https://en.bitcoin.it/wiki/Base58Check_encoding). It works on byte buffers rather than a
// big.Int and strings, so every intermediate copy of b can be cleared; it clears them.
func b58encode(b []byte) []byte {
	zeros := 0
	for zeros < len(b) && b[zeros] == 0 {
		zeros++
	}
	// log(256)/log(58) < 1.38, so this many base-58 digits always suffice.
	size := (len(b)-zeros)*138/100 + 1
	digits := make([]byte, size)
	high := size - 1
	for _, v := range b[zeros:] {
		carry := int(v)
		j := size - 1
		for ; j > high || carry != 0; j-- {
			carry += 256 * int(digits[j])
			digits[j] = byte(carry % 58)
			carry /= 58
		}
		high = j
	}
	skip := 0
	for skip < size && digits[skip] == 0 {
		skip++
	}
	out := make([]byte, zeros+size-skip)
	for i := 0; i < zeros; i++ {
		out[i] = '1'
	}
	for i, d := range digits[skip:] {
		out[zeros+i] = base58Alphabet[d]
	}
	wipe(digits)
	return out
}

// b58checkencode appends a 4-byte double-SHA256 checksum to payload (version byte included) and
// encodes the result in base 58. The checksummed copy is cleared before returning.
func b58checkencode(payload []byte) []byte {
	hash1 := sha256.Sum256(payload)
	hash2 := sha256.Sum256(hash1[:])
	wipe(hash1[:])

	buf := make([]byte, 0, len(payload)+4)
	buf = append(buf, payload...)
	buf = append(buf, hash2[:4]...)
	out := b58encode(buf)
	wipe(buf)
	return out
}
