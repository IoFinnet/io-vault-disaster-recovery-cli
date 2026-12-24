// Copyright (C) 2021 io finnet group, inc.
// SPDX-License-Identifier: AGPL-3.0-or-later
// Full license text available in LICENSE file in repository root.

package web

import (
	"errors"
	"fmt"
	"math/big"
	"path/filepath"

	"github.com/IoFinnet/io-vault-disaster-recovery-cli/internal/fileutils"
	"github.com/IoFinnet/io-vault-disaster-recovery-cli/internal/recoverypipeline"
	"github.com/IoFinnet/io-vault-disaster-recovery-cli/internal/ui"
	"github.com/decred/dcrd/dcrec/edwards/v2"
	"github.com/decred/dcrd/dcrec/secp256k1/v4"
	"github.com/ethereum/go-ethereum/accounts/keystore"
	"github.com/ethereum/go-ethereum/common"
	"github.com/google/uuid"
	"github.com/iofinnet/tss-lib/v3/crypto"
	"github.com/iofinnet/tss-lib/v3/crypto/vss"
	"github.com/iofinnet/tss-lib/v3/tss"
	"golang.org/x/crypto/sha3"
)

func runTool(vaultsDataFile []ui.VaultsDataFile, vaultID string, nonceOverride int, nonceOverrideSet bool, requestIDOverride string, quorumOverride int, exportKSFile, passwordForKS string, privateKeysPEM [][]byte) (
	address string, ecdsaSK, eddsaSK []byte, orderedVaults []ui.VaultPickerItem, exportedKsFile *string, warnings []string, welp error) {

	opts := recoverypipeline.Options{
		PrivateKeysPEM:    privateKeysPEM,
		Presentation:      recoverypipeline.ErrorPresentation{Path: filepath.Base, Err: fileutils.StripPathFromError},
		VaultID:           vaultID,
		NonceOverride:     nonceOverride,
		NonceOverrideSet:  nonceOverrideSet,
		RequestIDOverride: requestIDOverride,
	}

	inputs, err := recoverypipeline.Discover(vaultsDataFile, opts.Presentation)
	if err != nil {
		warnings = warningLines(inputs.Warnings())
		inputs.Close()
		welp = fileutils.StripPathFromError(err)
		return
	}
	defer inputs.Close()

	res, err := recoverypipeline.Prepare(inputs, opts)
	if err != nil {
		// What was found while reading the inputs (an unusable manifest, a file that does not
		// match it) often explains the failure, so it is returned with the error, also when only
		// listing the vaults.
		warnings = warningLines(inputs.Warnings())
		switch {
		case errors.Is(err, recoverypipeline.ErrPrivateKeyRequired):
			welp = fmt.Errorf("%s; supply the ML-KEM-768 private key PEM to decrypt it", err)
		case errors.Is(err, recoverypipeline.ErrAmbiguousRootRequestID):
			// The page has no request ID field, so the choice is made with the command-line tool.
			welp = fmt.Errorf("%s; the browser page cannot choose between them, so run the command-line tool "+
				"with -request-id set to the reshare to recover", err)
		case errors.Is(err, recoverypipeline.ErrRequestIDMismatch):
			welp = fmt.Errorf("%s; specify a request ID and threshold to disambiguate", err)
		default:
			welp = fileutils.StripPathFromError(err)
		}
		return
	}
	// The shares are cleared on every return below, including the listing pass and errors.
	defer res.Wipe()
	orderedVaults = res.OrderedVaults

	justListingVaults := vaultID == ""
	if justListingVaults {
		return "", nil, nil, orderedVaults, nil, nil, nil
	}
	// Returned with the result or the error below, so the page can say why a vault is short on
	// shares or was recovered from an older reshare.
	warnings = warningLines(res.Warnings)

	clearVaults := res.Vaults
	vaultAllSharesECDSA, vaultAllSharesEDDSA := res.SharesECDSA, res.SharesEdDSA
	vaultHasEDDSA := res.HasEdDSA
	mobileVaults, mobileFileThreshold := res.MobileVaults, res.MobileFileThreshold

	if _, ok := vaultAllSharesECDSA[vaultID]; !ok {
		welp = fmt.Errorf("⚠ provided files do not contain data for vault `%s` with the expected reshare nonce", vaultID)
		return
	}
	if vaultHasEDDSA[vaultID] && len(vaultAllSharesEDDSA[vaultID]) != len(vaultAllSharesECDSA[vaultID]) {
		welp = fmt.Errorf("⚠ count of EDDSA shares %d != count of ECDSA shares %d for vault `%s`",
			len(vaultAllSharesEDDSA[vaultID]), len(vaultAllSharesECDSA[vaultID]), vaultID)
		return
	}

	// Strict per-reshare threshold for mobile vaults: a mobile vault's quorum must come from its own
	// file (v5) or the -threshold flag — never from a .dr file that happens to cover the same vault.
	// A legacy v4 mobile file carries no threshold, so require the flag rather than silently reusing
	// a .dr-derived Quroum.
	if mobileVaults[vaultID] && !mobileFileThreshold[vaultID] && quorumOverride <= 0 {
		welp = fmt.Errorf("⚠ vault %s: mobile backup carries no threshold (re-export with an updated app for v5, or pass -threshold)", vaultID)
		return
	}
	tPlus1 := clearVaults[vaultID].Quroum
	if quorumOverride > 0 {
		tPlus1 = quorumOverride
	}
	if tPlus1 < 1 {
		welp = fmt.Errorf("⚠ vault %s: no threshold available for reconstruction (pass -threshold)", vaultID)
		return
	}
	vssSharesECDSA := make(vss.Shares, len(vaultAllSharesECDSA[vaultID]))
	vssSharesEDDSA := make(vss.Shares, len(vaultAllSharesEDDSA[vaultID]))
	if len(vaultAllSharesECDSA[vaultID]) < tPlus1 {
		welp = fmt.Errorf("⚠ not enough shares to recover the key for vault %s: need %d distinct shares, have %d", vaultID, tPlus1, len(vaultAllSharesECDSA[vaultID]))
		return
	}
	for i, el := range vaultAllSharesECDSA[vaultID] {
		vssSharesECDSA[i] = &vss.Share{
			Threshold: tPlus1 - 1,
			ID:        el.ShareID,
			Share:     el.Xi,
		}
	}
	if vaultHasEDDSA[vaultID] {
		for i, el := range vaultAllSharesEDDSA[vaultID] {
			vssSharesEDDSA[i] = &vss.Share{
				Threshold: tPlus1 - 1,
				ID:        el.ShareID,
				Share:     el.Xi,
			}
		}
	}

	// Re-construct the secret keys
	var ecdsaSKI, eddsaSKI *big.Int
	if ecdsaSKI, welp = vssSharesECDSA.ReConstruct(tss.S256()); welp != nil {
		return
	}
	if vaultHasEDDSA[vaultID] {
		if eddsaSKI, welp = vssSharesEDDSA.ReConstruct(tss.Edwards()); welp != nil {
			return
		}
		eddsaSK = leftPadTo32Bytes(eddsaSKI)
		eddsaSKI.SetInt64(0)
	}
	ecdsaSK = leftPadTo32Bytes(ecdsaSKI)
	ecdsaSKI.SetInt64(0)

	// The public keys derived from the recovered secrets must match the one in every share used.
	scl := secp256k1.ModNScalar{}
	scl.SetByteSlice(ecdsaSK)
	privKey := secp256k1.NewPrivateKey(&scl)
	pk := privKey.PubKey()
	ecPKPt, err := crypto.NewECPoint(tss.S256(), pk.X(), pk.Y())
	if err != nil {
		welp = err
		return
	}
	var edPKPt *crypto.ECPoint
	if vaultHasEDDSA[vaultID] {
		_, edPK, err := edwards.PrivKeyFromScalar(eddsaSK)
		if err != nil {
			welp = err
			return
		}
		if edPKPt, err = crypto.NewECPoint(tss.Edwards(), edPK.X, edPK.Y); err != nil {
			welp = err
			return
		}
	}
	if welp = res.VerifyRecoveredKeys(vaultID, ecPKPt, edPKPt); welp != nil {
		// A key that fails the check is not the vault's: never hand it back.
		clear(ecdsaSK)
		clear(eddsaSK)
		ecdsaSK, eddsaSK = nil, nil
		return
	}

	// encode Ethereum address for human sanity check
	if _, address, welp = getTSSPubKeyForEthereum(pk.X(), pk.Y()); welp != nil {
		return
	}

	// write out keystore file
	if len(exportKSFile) > 0 {
		if len(passwordForKS) == 0 {
			fmt.Println(ui.PlainTextf("NOTE: -password flag is required to export wallet v3 file `%s`. A wallet v3 file will not be created this time.\n", exportKSFile))
			return
		}
		ksUuid, err2 := uuid.NewRandom()
		if err2 != nil {
			welp = fmt.Errorf("⚠ could not create random uuid: %v", err2)
			return
		}
		key := &keystore.Key{
			Id:         ksUuid,
			Address:    common.HexToAddress(address),
			PrivateKey: privKey.ToECDSA(),
		}
		keyfile, err2 := keystore.EncryptKey(key, passwordForKS, keystore.StandardScryptN, keystore.StandardScryptP)
		if err2 != nil {
			welp = fmt.Errorf("⚠ could not create the wallet v3 file json: %v", err2)
			return
		}

		if welp = fileutils.WriteToNewFile(exportKSFile, keyfile, fileutils.PermissionOwnerRW); welp != nil {
			welp = fmt.Errorf("⚠ could not write the wallet v3 file: %v", welp)
			return
		}
		exportedKsFile = &exportKSFile
		fmt.Println(ui.PlainTextf("\nWrote a MetaMask wallet v3 (for ECDSA key only) to: %s.\n", exportKSFile))
	}
	return address, ecdsaSK, eddsaSK, orderedVaults, exportedKsFile, warnings, nil
}

// getTSSPubKeyForEthereum derives an Ethereum address from public key coordinates
func getTSSPubKeyForEthereum(x, y *big.Int) (*secp256k1.PublicKey, string, error) {
	if x == nil || y == nil {
		return nil, "", errors.New("invalid public key coordinates")
	}
	// Coordinates MUST be zero-padded to 32 bytes: big.Int.Bytes() strips leading zero bytes,
	// which would produce an under-length key that ParsePubKey rejects.
	uncompressed := make([]byte, 0, 65)
	uncompressed = append(uncompressed, 0x04)
	uncompressed = append(uncompressed, leftPadTo32Bytes(x)...)
	uncompressed = append(uncompressed, leftPadTo32Bytes(y)...)
	pubKey, err := secp256k1.ParsePubKey(uncompressed)
	if err != nil {
		return nil, "", err
	}
	var pubKeyBz [65]byte
	copy(pubKeyBz[:], pubKey.SerializeUncompressed())

	hash := sha3.NewLegacyKeccak256()
	hash.Write(pubKeyBz[1:])
	sum := hash.Sum(nil)
	addr := fmt.Sprintf("0x%s", common.Bytes2Hex(sum[len(sum)-20:]))

	// render the address in "checksum" format (mix of uppercase and lowercase chars)
	addr = common.HexToAddress(addr).Hex()
	return pubKey, addr, nil
}

// warningLines renders the warnings a recovery operator must not miss, as chosen by
// recoverypipeline.Warning.Reported. Each line starts with the warning code in brackets, so a
// client can match on it. A source is reduced to its base name so no server-side path reaches
// the page; the page sets each line as text, so archive entry names stay inert.
func warningLines(warnings []recoverypipeline.Warning) []string {
	var lines []string
	for _, w := range warnings {
		if !w.Reported() {
			continue
		}
		body := w.Message
		if w.SourceID != "" {
			body = fmt.Sprintf("%s: %s", filepath.Base(w.SourceID), body)
		}
		if w.VaultID != "" {
			body = fmt.Sprintf("%s (vault %s)", body, w.VaultID)
		}
		lines = append(lines, fmt.Sprintf("[%s] %s", w.Code, body))
	}
	return lines
}

// leftPadTo32Bytes pads the byte representation of a big.Int to 32 bytes with leading zeros.
func leftPadTo32Bytes(i *big.Int) []byte {
	padded := make([]byte, 32)
	if i == nil {
		return padded
	}
	bytes := i.Bytes()
	if len(bytes) >= 32 {
		return bytes
	}
	copy(padded[32-len(bytes):], bytes)
	return padded
}
