// Copyright (C) 2026 io finnet group, inc.
// SPDX-License-Identifier: AGPL-3.0-or-later
// Full license text available in LICENSE file in repository root.

package main

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"

	"github.com/IoFinnet/io-vault-disaster-recovery-cli/internal/fileutils"
	"github.com/IoFinnet/io-vault-disaster-recovery-cli/internal/tempdir"
	"github.com/IoFinnet/io-vault-disaster-recovery-cli/internal/wif"
	"github.com/ethereum/go-ethereum/accounts/keystore"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/stretchr/testify/require"
)

// runCLIWithTemp runs the CLI as runCLI does, with the system temporary directory pointed at tmp.
func runCLIWithTemp(t *testing.T, dir, tmp string, args ...string) (string, int) {
	t.Helper()
	exe, err := os.Executable()
	require.NoError(t, err)
	stdin, err := os.Open(os.DevNull)
	require.NoError(t, err)
	defer stdin.Close()

	cmd := exec.Command(exe, args...)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), runCLIEnv+"=1", "TMPDIR="+tmp, "TMP="+tmp, "TEMP="+tmp)
	cmd.Stdin = stdin
	out, err := cmd.CombinedOutput()
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) {
		return string(out), exitErr.ExitCode()
	}
	require.NoError(t, err)
	return string(out), 0
}

// exitedPID returns the id of a process that has already exited.
func exitedPID(t *testing.T) int {
	t.Helper()
	cmd := exec.Command(os.Args[0], "-test.run=^$")
	require.NoError(t, cmd.Run())
	return cmd.ProcessState.Pid()
}

// scanForSecrets fails if any regular file under the roots holds one of the secrets.
func scanForSecrets(t *testing.T, secrets []string, roots ...string) {
	t.Helper()
	for _, root := range roots {
		require.NoError(t, filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
			if err != nil || !d.Type().IsRegular() {
				return err
			}
			raw, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			for _, s := range secrets {
				require.NotContains(t, string(raw), s, "%s holds a secret", path)
			}
			return nil
		}))
	}
}

// A whole recovery from a Virtual Signer bundle (extracted into the temporary directory) with a
// wallet v3 export: afterwards no key is on disk in plain text, the run's temporary directory is
// gone, and the directory a crashed run left behind has been removed too.
func TestCLI_LeavesNoSecretOnDisk(t *testing.T) {
	work, tmp := t.TempDir(), t.TempDir()
	zipPath, privPEM, secret := oneVaultBundle(t, work, nil)
	require.NoError(t, os.WriteFile(filepath.Join(work, "vs_priv.pem"), privPEM, 0o600))

	stale := filepath.Join(tmp, tempdir.Prefix+strconv.Itoa(exitedPID(t))+"-00000000feedface")
	require.NoError(t, os.MkdirAll(filepath.Join(stale, "zip-1"), 0o700))
	require.NoError(t, os.WriteFile(filepath.Join(stale, tempdir.MarkerName), nil, 0o600))
	const canary = "CANARY-LEFT-BY-A-CRASHED-RUN"
	require.NoError(t, os.WriteFile(filepath.Join(stale, "zip-1", "share.json"), []byte(canary), 0o600))

	out, code := runCLIWithTemp(t, work, tmp,
		"-keys", "vs_priv.pem", "-vault-id", bundleVaultID,
		"-export", "wallet.json", "-password", "kat-test-only-password",
		filepath.Base(zipPath))
	require.Equal(t, 0, code, out)

	key := fmt.Sprintf("%064x", secret)
	keyBytes := secret.FillBytes(make([]byte, 32))
	secrets := []string{key, strings.ToUpper(key), wif.ToBitcoinWIF(keyBytes, false, true), wif.ToBitcoinWIF(keyBytes, true, true), canary}
	require.Contains(t, out, key, "the key is shown on screen, as intended")
	scanForSecrets(t, secrets, tmp, work)

	left, err := filepath.Glob(filepath.Join(tmp, tempdir.Prefix+"*"))
	require.NoError(t, err)
	require.Empty(t, left, "a temporary directory was left behind")

	// The export is there, on every OS, and is the recovered key, encrypted with the password.
	exported, err := os.ReadFile(filepath.Join(work, "wallet.json"))
	require.NoError(t, err)
	walletKey, err := keystore.DecryptKey(exported, "kat-test-only-password")
	require.NoError(t, err)
	require.Equal(t, keyBytes, crypto.FromECDSA(walletKey.PrivateKey), "the wallet holds another key")
	if runtime.GOOS != "windows" {
		fi, err := os.Stat(filepath.Join(work, "wallet.json"))
		require.NoError(t, err)
		require.Equal(t, os.FileMode(0o600), fi.Mode().Perm())
	}
	for _, e := range mustReadDir(t, work) {
		require.False(t, strings.HasSuffix(e, fileutils.PartialSuffix), "a partial export file was left behind: %s", e)
	}
}

func mustReadDir(t *testing.T, dir string) []string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	require.NoError(t, err)
	var names []string
	for _, e := range entries {
		names = append(names, e.Name())
	}
	return names
}

// The scan above only proves something if the run's temporary files go under the directory it
// scans: with that directory missing, extracting the bundle must fail.
func TestCLI_TemporaryFilesFollowTMPDIR(t *testing.T) {
	work := t.TempDir()
	zipPath, privPEM, _ := oneVaultBundle(t, work, nil)
	require.NoError(t, os.WriteFile(filepath.Join(work, "vs_priv.pem"), privPEM, 0o600))
	missing := filepath.Join(t.TempDir(), "does-not-exist")
	out, code := runCLIWithTemp(t, work, missing, "-keys", "vs_priv.pem", "-vault-id", bundleVaultID, filepath.Base(zipPath))
	require.NotEqual(t, 0, code, out)
	require.Contains(t, out, "temporary directory")
}
