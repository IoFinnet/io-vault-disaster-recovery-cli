// Copyright (C) 2021 io finnet group, inc.
// SPDX-License-Identifier: AGPL-3.0-or-later
// Full license text available in LICENSE file in repository root.

package main

import (
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/IoFinnet/io-vault-disaster-recovery-cli/internal/dr"
	"github.com/IoFinnet/io-vault-disaster-recovery-cli/internal/ui"
	"github.com/iofinnet/tss-lib/v3/crypto"
	"github.com/iofinnet/tss-lib/v3/crypto/vss"
	"github.com/stretchr/testify/require"
)

// runCLIEnv makes the test binary run the CLI instead of the tests, so a test can start the
// real CLI as a subprocess with redirected stdin and capture what a user would see.
const runCLIEnv = "RECOVERY_TOOL_RUN_CLI"

// afterRun, when set by a test file for this platform, runs in the CLI subprocess after run()
// returns and may print what the process looks like then.
var afterRun func()

func TestMain(m *testing.M) {
	if os.Getenv(runCLIEnv) == "1" {
		os.Args = append([]string{"recovery-tool"}, os.Args[1:]...)
		recordKeyWipes()
		code := run()
		reportKeyWipes()
		if afterRun != nil {
			afterRun()
		}
		os.Exit(code)
	}
	os.Exit(m.Run())
}

// runCLI starts the CLI with args and stdin redirected from an empty file, which is not a
// console. It returns the combined output and the exit code.
func runCLI(t *testing.T, dir string, args ...string) (string, int) {
	t.Helper()
	return runCLIWithEnv(t, dir, nil, args...)
}

// runCLIWithEnv is runCLI with extra environment variables for the subprocess.
func runCLIWithEnv(t *testing.T, dir string, env []string, args ...string) (string, int) {
	t.Helper()
	exe, err := os.Executable()
	require.NoError(t, err)

	stdin, err := os.Open(os.DevNull)
	require.NoError(t, err)
	defer stdin.Close()

	cmd := exec.Command(exe, args...)
	cmd.Dir = dir
	cmd.Env = append(append(os.Environ(), runCLIEnv+"=1"), env...)
	cmd.Stdin = stdin
	out, err := cmd.CombinedOutput()

	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) {
		return string(out), exitErr.ExitCode()
	}
	require.NoError(t, err)
	return string(out), 0
}

// TestCLI_MissingKeyFile runs on every OS in CI, including Windows, where BONY-3902 was seen:
// the CLI exited with code 1 and did not show which -keys file was missing.
func TestCLI_MissingKeyFile(t *testing.T) {
	dir := t.TempDir()
	share := []bundleFile{{name: "dr/v1/share.dr", data: []byte{0x01, 0x02}}}
	writeBundleZip(t, filepath.Join(dir, "vs1.zip"), "signer-1", bundleVaultID, share)
	writeBundleZip(t, filepath.Join(dir, "vs2.zip"), "signer-2", bundleVaultID, share)
	require.NoError(t, os.WriteFile(filepath.Join(dir, "vs1_priv.pem"), []byte("key"), 0o600))

	out, code := runCLI(t, dir,
		"-keys", "vs1_priv.pem", "-keys", "does-not-exist.pem", "-vault-id", bundleVaultID, "vs1.zip", "vs2.zip")

	require.Equal(t, 1, code, out)
	require.Contains(t, out, "does-not-exist.pem")
	require.NotContains(t, out, "All mnemonics entered")
}

// The CLI ends at showing the recovered keys and addresses. Next to the EdDSA key it must warn
// that the key is a raw scalar and point to the guide, and it must not print any chain tool
// command, a command-line private key or a Bittensor address.
func TestCLI_EdDSAOutput_PointsToGuide(t *testing.T) {
	dir := t.TempDir()
	priv, privPEM := genMLKEMKeyPEM(t)
	require.NoError(t, os.WriteFile(filepath.Join(dir, "vs_priv.pem"), privPEM, 0o600))

	const (
		vaultID   = "cli-eddsa-vault"
		requestID = "keygen-1"
		threshold = 2
		n         = 3
	)
	var (
		ecdsaPub    *crypto.ECPoint
		ecdsaShares vss.Shares
	)
	// A coordinate with a leading zero byte serializes short and fails to parse, for reasons
	// unrelated to this test. Draw again rather than inherit that flake.
	for {
		_, ecdsaPub, ecdsaShares = makeVSSSharesS256(t, threshold, n)
		if len(ecdsaPub.X().Bytes()) == 32 && len(ecdsaPub.Y().Bytes()) == 32 {
			break
		}
	}
	eddsaSecret, eddsaPub, eddsaShares := makeVSSSharesEdwards(t, threshold, n)

	args := []string{"-keys", "vs_priv.pem", "-vault-id", vaultID}
	for i := 0; i < n; i++ {
		ecPayload := &dr.ECDSASharesAndVaultId{
			Data:      []*dr.ECDSAShare{{Xi: ecdsaShares[i].Share, ShareID: ecdsaShares[i].ID, ECDSAPub: ecPointMirror("secp256k1", ecdsaPub)}},
			VaultId:   vaultID,
			Threshold: threshold,
		}
		ecMeta := dr.FileEnvelope{VaultId: vaultID, RequestId: requestID, Algo: "ECDSA", Curve: "secp256k1"}
		ecName := fmt.Sprintf("device%d.ecdsa.secp256k1.dr", i)
		writeDRFile(t, dir, ecName, priv.EncapsulationKey(), ecMeta, ecPayload)

		edPayload := &dr.EdDSASharesAndVaultId{
			Data:      []*dr.EdDSAShare{{Xi: eddsaShares[i].Share, ShareID: eddsaShares[i].ID, EDDSAPub: ecPointMirror("ed25519", eddsaPub)}},
			VaultId:   vaultID,
			Threshold: threshold,
		}
		edMeta := dr.FileEnvelope{VaultId: vaultID, RequestId: requestID, Algo: "EDDSA", Curve: "ed25519"}
		edName := fmt.Sprintf("device%d.eddsa.ed25519.dr", i)
		writeDRFile(t, dir, edName, priv.EncapsulationKey(), edMeta, edPayload)

		args = append(args, ecName, edName)
	}

	out, code := runCLI(t, dir, args...)

	require.Equal(t, 0, code, out)
	require.Contains(t, out, hex.EncodeToString(leftPadTo32Bytes(eddsaSecret)))
	require.Contains(t, out, "Solana Address: ")
	require.Contains(t, out, "XRP Address: ")
	require.Contains(t, out, "raw Ed25519 scalar")
	require.Contains(t, out, ui.EdDSAGuideURL)
	for _, forbidden := range []string{"Bittensor", "npm ", "--private-key", "-web flag"} {
		require.NotContains(t, out, forbidden)
	}
	// Word boundaries: random base58 addresses and WIFs may contain these letters.
	require.NotRegexp(t, `\b(TAO|SS58)\b`, out)
}
