// Copyright (C) 2021 io finnet group, inc.
// SPDX-License-Identifier: AGPL-3.0-or-later
// Full license text available in LICENSE file in repository root.

package dr

import (
	"crypto/elliptic"
	"fmt"

	"github.com/iofinnet/tss-lib/v4/tss"
)

// ResolveCurve maps a tss-lib/v4 curve name from a decrypted ECPoint to the matching curve used
// by vss.Shares.ReConstruct.
func ResolveCurve(name string) (elliptic.Curve, error) {
	switch name {
	case "secp256k1":
		return tss.S256(), nil
	case "ed25519":
		return tss.Edwards(), nil
	default:
		return nil, fmt.Errorf("unsupported curve %q in .dr file", name)
	}
}
