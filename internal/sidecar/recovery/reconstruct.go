// Copyright (C) 2021 io finnet group, inc.
// SPDX-License-Identifier: AGPL-3.0-or-later
// Full license text available in LICENSE file in repository root.

package recovery

import (
	"encoding/hex"
	"math/big"

	"github.com/IoFinnet/io-vault-disaster-recovery-cli/internal/recoverypipeline"
	"github.com/IoFinnet/io-vault-disaster-recovery-cli/internal/sidecar"
	"github.com/IoFinnet/io-vault-disaster-recovery-cli/internal/sidecar/protocol"
	"github.com/IoFinnet/io-vault-disaster-recovery-cli/internal/solana"
	"github.com/IoFinnet/io-vault-disaster-recovery-cli/internal/xrpl"
	"github.com/decred/dcrd/dcrec/edwards/v2"
	"github.com/decred/dcrd/dcrec/secp256k1/v4"
	ethcrypto "github.com/ethereum/go-ethereum/crypto"
	"github.com/iofinnet/tss-lib/v3/crypto"
	"github.com/iofinnet/tss-lib/v3/crypto/vss"
	"github.com/iofinnet/tss-lib/v3/tss"
)

// reconstruct rebuilds one vault's keys from the decoded shares, with the same rules as the
// browser mode's runTool (internal/web/tool.go), and checks them against every share used before
// it returns them.
func reconstruct(res *recoverypipeline.Result, vaultID string, thresholdOverride int) (*sidecar.Recovered, error) {
	vault := res.Vaults[vaultID]
	sharesECDSA := res.SharesECDSA[vaultID]
	sharesEdDSA := res.SharesEdDSA[vaultID]
	hasEdDSA := res.HasEdDSA[vaultID]
	if vault == nil || len(sharesECDSA) == 0 {
		return nil, protocol.OpError(protocol.CodeUnknownVault, "the backup files hold no vault %s", vaultID)
	}
	if hasEdDSA && len(sharesEdDSA) != len(sharesECDSA) {
		return nil, protocol.OpError(protocol.CodeInternal, "vault %s has %d EdDSA shares but %d ECDSA shares",
			vaultID, len(sharesEdDSA), len(sharesECDSA))
	}

	// A mobile vault's threshold comes from its own file (v5) or the user, never from a .dr file
	// that covers the same vault. A v4 mobile backup carries none.
	if res.MobileVaults[vaultID] && !res.MobileFileThreshold[vaultID] && thresholdOverride <= 0 {
		return nil, protocol.OpError(protocol.CodeThresholdRequired,
			"the mobile backup of vault %s carries no threshold: enter the vault's threshold", vaultID)
	}
	threshold := vault.Quroum
	if thresholdOverride > 0 {
		threshold = thresholdOverride
	}
	if threshold < 1 {
		return nil, protocol.OpError(protocol.CodeThresholdRequired, "vault %s has no threshold: enter the vault's threshold", vaultID)
	}
	if len(sharesECDSA) < threshold {
		return nil, protocol.OpError(protocol.CodeNotEnoughShares,
			"not enough shares to recover vault %s: need %d distinct shares, have %d", vaultID, threshold, len(sharesECDSA))
	}

	vssECDSA := make(vss.Shares, len(sharesECDSA))
	for i, s := range sharesECDSA {
		vssECDSA[i] = &vss.Share{Threshold: threshold - 1, ID: s.ShareID, Share: s.Xi}
	}
	ecSKI, err := vssECDSA.ReConstruct(tss.S256())
	if err != nil {
		return nil, err
	}
	ecSK := leftPad32(ecSKI)
	wipeInt(ecSKI)

	var edSK []byte
	if hasEdDSA {
		vssEdDSA := make(vss.Shares, len(sharesEdDSA))
		for i, s := range sharesEdDSA {
			vssEdDSA[i] = &vss.Share{Threshold: threshold - 1, ID: s.ShareID, Share: s.Xi}
		}
		edSKI, err := vssEdDSA.ReConstruct(tss.Edwards())
		if err != nil {
			clear(ecSK)
			return nil, err
		}
		edSK = leftPad32(edSKI)
		wipeInt(edSKI)
	}

	recovered, err := publicData(res, vaultID, threshold, ecSK, edSK)
	if err != nil {
		// A key that does not match the shares is not the vault's, and a key whose public data
		// cannot be derived cannot be shown: either way it never leaves here.
		clear(ecSK)
		clear(edSK)
		return nil, err
	}
	return recovered, nil
}

// publicData derives the public keys and addresses, checks the public keys against the shares and
// wraps the secrets in keys. The keys own ecSK and edSK once it returns without an error.
func publicData(res *recoverypipeline.Result, vaultID string, threshold int, ecSK, edSK []byte) (*sidecar.Recovered, error) {
	var scalar secp256k1.ModNScalar
	scalar.SetByteSlice(ecSK)
	ecPriv := secp256k1.NewPrivateKey(&scalar)
	defer ecPriv.Zero()
	scalar.Zero()
	ecPub := ecPriv.PubKey()
	ecPoint, err := crypto.NewECPoint(tss.S256(), ecPub.X(), ecPub.Y())
	if err != nil {
		return nil, err
	}

	var (
		edPoint *crypto.ECPoint
		edPub   []byte
	)
	if edSK != nil {
		priv, pub, err := edwards.PrivKeyFromScalar(edSK)
		if err != nil {
			return nil, err
		}
		// The library keeps its own copy of the scalar; edSK is what the key keeps. The copies its
		// scalar multiplication makes inside the library cannot be reached.
		wipeInt(priv.GetD())
		if edPoint, err = crypto.NewECPoint(tss.Edwards(), pub.X, pub.Y); err != nil {
			return nil, err
		}
		edPub = pub.SerializeCompressed()
	}

	if err := res.VerifyRecoveredKeys(vaultID, ecPoint, edPoint); err != nil {
		return nil, protocol.OpError(protocol.CodeKeyMismatch, "%s", message(err))
	}

	recovered := &sidecar.Recovered{
		Vault:     vaultID,
		Threshold: threshold,
		ECDSA: sidecar.RecoveredECDSA{
			PublicKey:       hex.EncodeToString(ecPub.SerializeCompressed()),
			EthereumAddress: ethcrypto.PubkeyToAddress(*ecPub.ToECDSA()).Hex(),
			Key:             &ecdsaKey{sk: ecSK},
		},
	}
	if edSK != nil {
		// The key is verified by now. An address that cannot be derived is left out, as the
		// browser mode does: the protocol makes both optional.
		xrplAddress, _ := xrpl.DeriveXRPLAddress(edPub)
		solanaAddress, _ := solana.DeriveSolanaAddress(edPub)
		recovered.EdDSA = &sidecar.RecoveredEdDSA{
			PublicKey:     hex.EncodeToString(edPub),
			XRPLAddress:   xrplAddress,
			SolanaAddress: solanaAddress,
			Key:           &eddsaKey{sk: edSK},
		}
	}
	return recovered, nil
}

// wipeInt overwrites x's digits, then sets it to zero. SetInt64(0) alone keeps the old digits in
// the backing array.
func wipeInt(x *big.Int) {
	if x == nil {
		return
	}
	clear(x.Bits())
	x.SetInt64(0)
}

// wipeShares overwrites the secret value of every decoded share in res. Enough shares of a vault
// amount to its key, so they are cleared as soon as a request no longer needs them.
func wipeShares(res *recoverypipeline.Result) {
	if res == nil {
		return
	}
	for _, shares := range res.SharesECDSA {
		for _, s := range shares {
			if s != nil {
				wipeInt(s.Xi)
			}
		}
	}
	for _, shares := range res.SharesEdDSA {
		for _, s := range shares {
			if s != nil {
				wipeInt(s.Xi)
			}
		}
	}
}

// leftPad32 returns i as 32 big-endian bytes.
func leftPad32(i *big.Int) []byte {
	out := make([]byte, 32)
	i.FillBytes(out)
	return out
}
