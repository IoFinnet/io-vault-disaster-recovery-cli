// Copyright (C) 2021 io finnet group, inc.
// SPDX-License-Identifier: AGPL-3.0-or-later
// Full license text available in LICENSE file in repository root.

package main

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

// runCLIEnv makes the test binary run the CLI instead of the tests, so a test can start the
// real CLI as a subprocess with redirected stdin and capture what a user would see.
const runCLIEnv = "RECOVERY_TOOL_RUN_CLI"

func TestMain(m *testing.M) {
	if os.Getenv(runCLIEnv) == "1" {
		os.Args = append([]string{"recovery-tool"}, os.Args[1:]...)
		os.Exit(run())
	}
	os.Exit(m.Run())
}

// runCLI starts the CLI with args and stdin redirected from an empty file, which is not a
// console. It returns the combined output and the exit code.
func runCLI(t *testing.T, dir string, args ...string) (string, int) {
	t.Helper()
	exe, err := os.Executable()
	require.NoError(t, err)

	stdin, err := os.Open(os.DevNull)
	require.NoError(t, err)
	defer stdin.Close()

	cmd := exec.Command(exe, args...)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), runCLIEnv+"=1")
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
