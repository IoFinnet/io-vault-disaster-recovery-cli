// Copyright © 2026 io finnet group, inc
//
// This file is part of io finnet's tss-lib. The full copyright notice, including
// terms governing use, modification, and redistribution, is contained in the
// file LICENSE at the root of the source code distribution tree.

package prawnsframe

import (
	"errors"
	"math/big"
)

// Item is one RLP value: a byte string or a list. A nil List with Bytes
// nil encodes as the empty string; an empty non-nil List encodes as the
// empty list. Frames, witnesses and fee pairs are lists; quantities,
// addresses, calldata and signatures are byte strings.
type Item struct {
	Bytes []byte
	List  []Item
}

// Str makes a byte-string item.
func Str(b []byte) Item { return Item{Bytes: b} }

// List makes a list item; an empty list is distinct from an empty string.
func List(items ...Item) Item {
	if items == nil {
		items = []Item{}
	}
	return Item{List: items}
}

// Quantity encodes an unsigned integer minimally: zero is the empty string.
func Quantity(v *big.Int) Item {
	if v == nil || v.Sign() == 0 {
		return Str(nil)
	}
	return Str(v.Bytes())
}

// QuantityU64 is Quantity for a machine integer.
func QuantityU64(v uint64) Item { return Quantity(new(big.Int).SetUint64(v)) }

func lengthPrefix(short byte, n int) []byte {
	if n < 56 {
		return []byte{short + byte(n)}
	}
	size := new(big.Int).SetUint64(uint64(n)).Bytes()
	return append([]byte{short + 55 + byte(len(size))}, size...)
}

// Encode writes the canonical RLP of an item.
func Encode(it Item) []byte {
	if it.List != nil {
		var body []byte
		for _, x := range it.List {
			body = append(body, Encode(x)...)
		}
		return append(lengthPrefix(0xc0, len(body)), body...)
	}
	if len(it.Bytes) == 1 && it.Bytes[0] < 0x80 {
		return []byte{it.Bytes[0]}
	}
	return append(lengthPrefix(0x80, len(it.Bytes)), it.Bytes...)
}

var errRLP = errors.New("malformed RLP")

// Decode parses one canonical RLP item and requires full consumption.
func Decode(b []byte) (Item, error) {
	it, n, err := decode(b)
	if err != nil {
		return Item{}, err
	}
	if n != len(b) {
		return Item{}, errRLP
	}
	return it, nil
}

func decode(b []byte) (Item, int, error) {
	if len(b) == 0 {
		return Item{}, 0, errRLP
	}
	p := int(b[0])
	switch {
	case p < 0x80:
		return Str(b[:1]), 1, nil
	case p < 0xb8:
		n := p - 0x80
		if len(b) < 1+n || (n == 1 && b[1] < 0x80) {
			return Item{}, 0, errRLP
		}
		return Str(b[1 : 1+n]), 1 + n, nil
	case p < 0xc0:
		ln := p - 0xb7
		n, s, err := longLength(b, ln)
		if err != nil {
			return Item{}, 0, errRLP
		}
		return Str(b[s : s+n]), s + n, nil
	case p < 0xf8:
		n := p - 0xc0
		return decodeList(b, 1, n)
	default:
		ln := p - 0xf7
		n, s, err := longLength(b, ln)
		if err != nil {
			return Item{}, 0, errRLP
		}
		return decodeList(b, s, n)
	}
}

func longLength(b []byte, ln int) (int, int, error) {
	if ln < 1 || ln > 8 || len(b) < 1+ln || b[1] == 0 {
		return 0, 0, errRLP
	}
	start := 1 + ln
	var n uint64
	for _, x := range b[1:start] {
		n = n<<8 | uint64(x)
	}
	if n < 56 || n > uint64(len(b)-start) {
		return 0, 0, errRLP
	}
	return int(n), start, nil
}

func decodeList(b []byte, start, n int) (Item, int, error) {
	if n > len(b)-start {
		return Item{}, 0, errRLP
	}
	items := []Item{}
	pos := start
	for pos < start+n {
		it, used, err := decode(b[pos : start+n])
		if err != nil {
			return Item{}, 0, err
		}
		items = append(items, it)
		pos += used
	}
	return List(items...), start + n, nil
}
