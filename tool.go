// Copyright (C) 2021 io finnet group, inc.
// SPDX-License-Identifier: AGPL-3.0-or-later
// Full license text available in LICENSE file in repository root.

package main

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"

	"github.com/IoFinnet/io-vault-disaster-recovery-cli/internal/fileutils"
	"github.com/IoFinnet/io-vault-disaster-recovery-cli/internal/recoverypipeline"
	"github.com/IoFinnet/io-vault-disaster-recovery-cli/internal/secret"
	"github.com/IoFinnet/io-vault-disaster-recovery-cli/internal/ui"
	"github.com/decred/dcrd/dcrec/secp256k1/v4"
	"github.com/ethereum/go-ethereum/accounts/keystore"
	"github.com/ethereum/go-ethereum/common"
	"github.com/google/uuid"
	"golang.org/x/crypto/sha3"
)

// wipe clears secret buffers and encryptDataV3 encrypts the wallet v3 key. Tests swap them to see
// what was cleared and what was encrypted; tests that do must not run in parallel.
var (
	wipe          = secret.Wipe
	encryptDataV3 = keystore.EncryptDataV3
)

func runTool(inputs *recoverypipeline.InputSet, vaultID string, nonceOverride int, nonceOverrideSet bool, requestIDOverride string, quorumOverride int, exportKSFile, passwordForKS string, privateKeysPEM [][]byte) (
	address string, ecdsaSK, eddsaSK []byte, orderedVaults []ui.VaultPickerItem, exportedKsFile *string, welp error) {

	if nonceOverrideSet {
		fmt.Printf("\n⚠ Using reshare nonce override: %d. Be sure to set the threshold of the vault at this reshare point with -threshold, or recovery will produce incorrect data.\n", nonceOverride)
	}
	if requestIDOverride != "" {
		fmt.Printf("\n⚠ Using request id override: %s. Be sure to set the threshold of the vault at this reshare point with -threshold, or recovery will produce incorrect data.\n", requestIDOverride)
	}
	if quorumOverride > 0 {
		fmt.Printf("\n⚠ Using vault quorum override: %d.\n", quorumOverride)
	}
	if nonceOverrideSet || requestIDOverride != "" || quorumOverride > 0 {
		println()
	}

	opts := recoverypipeline.Options{
		PrivateKeysPEM:    privateKeysPEM,
		VaultID:           vaultID,
		NonceOverride:     nonceOverride,
		NonceOverrideSet:  nonceOverrideSet,
		RequestIDOverride: requestIDOverride,
	}
	res, err := recoverypipeline.Prepare(inputs, opts)
	if err != nil {
		// What was found while reading the inputs (an unusable manifest, a file that does not
		// match it) often explains the failure, so it is shown before the error.
		for _, line := range pipelineWarningLines(inputs.Warnings()) {
			fmt.Println(line)
		}
		switch {
		case errors.Is(err, recoverypipeline.ErrPrivateKeyRequired):
			welp = fmt.Errorf("%s; use -keys to supply one or more ML-KEM-768 private key PEM paths", err)
		case errors.Is(err, recoverypipeline.ErrAmbiguousRootRequestID):
			welp = fmt.Errorf("%s; specify -request-id to disambiguate", err)
		case errors.Is(err, recoverypipeline.ErrRequestIDMismatch):
			welp = fmt.Errorf("%s. Specify -request-id and -threshold to disambiguate", err)
		default:
			welp = err
		}
		return
	}
	// The shares are cleared on every return below, including the listing pass and errors.
	defer res.Wipe()
	// On an error the keys are not returned, so they are cleared here.
	defer func() {
		if welp != nil {
			wipe(ecdsaSK)
			wipe(eddsaSK)
			ecdsaSK, eddsaSK = nil, nil
		}
	}()
	orderedVaults = res.OrderedVaults

	justListingVaults := vaultID == ""
	if !justListingVaults {
		if cerr := inputs.Close(); cerr != nil {
			res.Warnings = append(res.Warnings, recoverypipeline.Warning{
				Code:    recoverypipeline.WarningCleanupFailed,
				Message: fmt.Sprintf("failed to remove temporary recovery files: %s", cerr),
			})
		}
	}
	if reportPipelineWarnings(justListingVaults, len(orderedVaults)) {
		for _, line := range pipelineWarningLines(res.Warnings) {
			fmt.Println(line)
		}
	}
	if justListingVaults {
		return "", nil, nil, orderedVaults, nil, nil
	}

	clearVaults := res.Vaults
	vaultAllSharesECDSA, vaultAllSharesEDDSA := res.SharesECDSA, res.SharesEdDSA
	vaultHasEDDSA := res.HasEdDSA
	mobileVaults, mobileFileThreshold := res.MobileVaults, res.MobileFileThreshold

	println()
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
	if len(vaultAllSharesECDSA[vaultID]) < tPlus1 {
		welp = fmt.Errorf("⚠ not enough shares for vault %s: need %d distinct shares, have %d. Are you using the newest files?",
			vaultID, tPlus1, len(vaultAllSharesECDSA[vaultID]))
		return
	}

	// Rebuild the keys and check them against the public key in every share used. The shares stay
	// in res and are cleared by res.Wipe; the keys are cleared by the caller, or below on an error.
	keys, err := res.MasterKeys(vaultID, tPlus1)
	if err != nil {
		welp = err
		return
	}
	ecdsaSK, eddsaSK = keys.ECDSA, keys.EdDSA
	pk := keys.ECDSAPub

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
		keyfile, err2 := encryptWalletV3(ecdsaSK, common.HexToAddress(address), ksUuid, passwordForKS)
		if err2 != nil {
			welp = fmt.Errorf("⚠ could not create the wallet v3 file json %s: %v", exportKSFile, err2)
			return
		}
		if err := fileutils.WriteToNewFile(exportKSFile, keyfile, fileutils.PermissionOwnerRW); err != nil {
			welp = fmt.Errorf("⚠ could not write the wallet v3 file %s: %v", exportKSFile, err)
			return
		}
		exportedKsFile = &exportKSFile
		fmt.Println(ui.PlainTextf("\nWrote a MetaMask wallet v3 (for ECDSA key only) to: %s\n", exportKSFile))
	}
	return address, ecdsaSK, eddsaSK, orderedVaults, exportedKsFile, nil
}

// reportPipelineWarnings reports whether this Prepare pass owns warning output. The
// recovery pass always does. The listing pass does only when it found no vaults: an
// empty list means no vault can be selected, so no recovery pass will follow and a
// dropped input file would otherwise go unmentioned. The two conditions are mutually
// exclusive, which is what keeps the output to at most one block per run.
func reportPipelineWarnings(justListingVaults bool, vaultCount int) bool {
	return !justListingVaults || vaultCount == 0
}

// pipelineWarningLines renders the warnings a recovery operator must not miss, as chosen by
// recoverypipeline.Warning.Reported.
//
// Messages already name the offending entry, so a line adds only the warning code (stable,
// for scripts that check the output), the archive it came from and the vault it was
// declared for, when known. Every line goes through
// ui.PlainTextf: entry names come from an untrusted archive and must not be able to
// emit terminal escapes.
func pipelineWarningLines(warnings []recoverypipeline.Warning) []string {
	lines := make([]string, 0, len(warnings))
	for _, w := range warnings {
		if !w.Reported() {
			continue
		}
		body := w.Message
		if w.SourceID != "" {
			body = fmt.Sprintf("%s: %s", w.SourceID, body)
		}
		if w.VaultID != "" {
			body = fmt.Sprintf("%s (vault %s)", body, w.VaultID)
		}
		lines = append(lines, ui.PlainTextf("⚠ [%s] %s", w.Code, body))
	}
	return lines
}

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
	addr := fmt.Sprintf("0x%s", hex.EncodeToString(sum[len(sum)-20:]))

	// render the address in "checksum" format (mix of uppercase and lowercase chars)
	addr = common.HexToAddress(addr).Hex()
	return pubKey, addr, nil
}

// leftPadTo32Bytes pads the byte representation of a big.Int to 32 bytes with leading zeros,
// writing straight into the result. It is used for public key coordinates. A value longer than 32
// bytes cannot be a coordinate on either curve and is returned whole, so the caller's parse fails;
// internal/hd has its own copy, which keeps the low 32 bytes instead; valid input reaches neither.
func leftPadTo32Bytes(i *big.Int) []byte {
	if i == nil {
		return make([]byte, 32)
	}
	if (i.BitLen()+7)/8 > 32 {
		return i.Bytes()
	}
	return i.FillBytes(make([]byte, 32))
}

// walletV3JSON has the layout of go-ethereum's keystore file (encryptedKeyJSONV3), field for field
// and in the same order, so the file matches what keystore.EncryptKey writes.
type walletV3JSON struct {
	Address string              `json:"address"`
	Crypto  keystore.CryptoJSON `json:"crypto"`
	Id      string              `json:"id"`
	Version int                 `json:"version"`
}

// encryptWalletV3 builds a wallet v3 (keystore) file for the 32-byte secp256k1 key sk. It does what
// keystore.EncryptKey does, minus the key copy EncryptKey makes from a big.Int and never clears: the
// key is copied into one buffer, encrypted and cleared. sk itself is left to the caller.
func encryptWalletV3(sk []byte, address common.Address, id uuid.UUID, password string) ([]byte, error) {
	if len(sk) != 32 {
		return nil, fmt.Errorf("invalid ECDSA key length %d", len(sk))
	}
	keyBytes := bytes.Clone(sk)
	defer wipe(keyBytes)
	auth := []byte(password)
	defer wipe(auth)
	cryptoJSON, err := encryptDataV3(keyBytes, auth, keystore.StandardScryptN, keystore.StandardScryptP)
	if err != nil {
		return nil, err
	}
	return json.Marshal(walletV3JSON{
		Address: hex.EncodeToString(address[:]),
		Crypto:  cryptoJSON,
		Id:      id.String(),
		Version: 3,
	})
}
