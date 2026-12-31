// Copyright (C) 2021 io finnet group, inc.
// SPDX-License-Identifier: AGPL-3.0-or-later
// Full license text available in LICENSE file in repository root.

package main

import (
	"bytes"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// recordKeyWipesEnv makes the CLI subprocess record what goes through the wipe hook and, after
// run() returns, print every cleared 32-byte buffer and whether it is zero now.
const recordKeyWipesEnv = "RECOVERY_TOOL_RECORD_KEY_WIPES"

var keyWipes [][2][]byte // a copy taken before the clear, then the buffer itself

func recordKeyWipes() {
	if os.Getenv(recordKeyWipesEnv) != "1" {
		return
	}
	orig := wipe
	wipe = func(b []byte) {
		if len(b) == 32 {
			keyWipes = append(keyWipes, [2][]byte{bytes.Clone(b), b})
		}
		orig(b)
	}
}

func reportKeyWipes() {
	if os.Getenv(recordKeyWipesEnv) != "1" {
		return
	}
	for _, w := range keyWipes {
		fmt.Printf("CLEARED-32 %s zero=%t\n", hex.EncodeToString(w[0]), bytes.Equal(w[1], make([]byte, 32)))
	}
}

// After printing them, run() clears the recovered ECDSA and EdDSA master keys it got back from
// runTool. The CLI runs as a subprocess on real .dr files; it reports what it cleared on exit.
func TestRun_ClearsRecoveredKeys(t *testing.T) {
	v := newDRVault(t, 2, 3, 2)
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "vs_priv.pem")
	require.NoError(t, os.WriteFile(keyPath, v.keyPEM, 0o600))
	args := []string{"-keys", keyPath, "-vault-id", v.id}
	for _, f := range v.files {
		args = append(args, f.File)
	}

	out, code := runCLIWithEnv(t, dir, []string{recordKeyWipesEnv + "=1"}, args...)
	require.Equal(t, 0, code, out)

	for name, key := range map[string][]byte{"ECDSA": leftPadTo32Bytes(v.ecSecret), "EdDSA": leftPadTo32Bytes(v.edSecret)} {
		k := hex.EncodeToString(key)
		require.Contains(t, out, k, "the %s key was not printed", name)
		require.Contains(t, out, "CLEARED-32 "+k+" zero=true", "the %s key was not cleared", name)
		require.NotContains(t, out, "CLEARED-32 "+k+" zero=false")
	}
	require.False(t, strings.Contains(out, "zero=false"), "a cleared buffer is not zero")
}
