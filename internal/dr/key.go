// Copyright (C) 2021 io finnet group, inc.
// SPDX-License-Identifier: AGPL-3.0-or-later
// Full license text available in LICENSE file in repository root.

package dr

import (
	"crypto/mlkem"
	"encoding/pem"
	"fmt"

	"github.com/IoFinnet/io-vault-disaster-recovery-cli/internal/limits"
)

// CheckPrivateKeyPEM reports whether pemBytes is an ML-KEM-768 private key that DecryptFile can
// use, so a frontend can refuse a wrong key file when it is picked rather than at decryption.
// Its errors name what is wrong and never quote the key.
func CheckPrivateKeyPEM(pemBytes []byte) error {
	if len(pemBytes) > limits.MaxPEMBytes {
		return limits.Exceeded("the private key PEM", limits.MaxPEMBytes, "")
	}
	block, _ := pem.Decode(pemBytes)
	if block == nil {
		return fmt.Errorf("not a PEM file")
	}
	defer clear(block.Bytes)
	seed, err := parseMLKEM768PrivateKeyPKCS8(block.Bytes)
	if err != nil {
		return fmt.Errorf("not an ML-KEM-768 private key")
	}
	defer clear(seed)
	if _, err := mlkem.NewDecapsulationKey768(seed); err != nil {
		return fmt.Errorf("not a valid ML-KEM-768 private key")
	}
	return nil
}
