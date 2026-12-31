// Copyright (C) 2021 io finnet group, inc.
// SPDX-License-Identifier: AGPL-3.0-or-later
// Full license text available in LICENSE file in repository root.

package recovery

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/IoFinnet/io-vault-disaster-recovery-cli/internal/sidecar/protocol"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// fakeShare marks everything under dir as a network share for the rest of the test.
func fakeShare(t *testing.T, dir string) {
	t.Helper()
	share, err := filepath.EvalSymlinks(dir)
	require.NoError(t, err)
	saved := remoteFn
	remoteFn = func(path string) (bool, error) {
		return path == share || strings.HasPrefix(path, share+string(filepath.Separator)), nil
	}
	t.Cleanup(func() { remoteFn = saved })
}

// A link on a local disk that leads to a share is refused: the check looks at where the path
// resolves, not at how it is written.
func TestCheckLocalFollowsLinks(t *testing.T) {
	root := t.TempDir()
	share := filepath.Join(root, "share")
	require.NoError(t, os.Mkdir(share, 0o700))
	require.NoError(t, os.WriteFile(filepath.Join(share, "a.json"), []byte("{}"), 0o600))
	link := filepath.Join(root, "local-looking")
	if err := os.Symlink(share, link); err != nil {
		t.Skipf("cannot create a link here: %v", err)
	}
	fakeShare(t, share)

	for _, p := range []string{
		filepath.Join(share, "a.json"),
		filepath.Join(link, "a.json"),
		filepath.Join(link, "new-export.json"), // not there yet: its folder is checked
	} {
		err := checkLocal(p)
		assert.Equal(t, protocol.CodeBadPath, opCode(t, err), p)
		assert.Contains(t, err.Error(), "network drive")
	}
	require.NoError(t, checkLocal(filepath.Join(root, "elsewhere.json")))
}

// A picked file is checked again when it is read: pointing its link at a share after it was
// added does not get it read from there.
func TestFileIsCheckedAgainWhenRead(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	local := filepath.Join(root, "local")
	share := filepath.Join(root, "share")
	require.NoError(t, os.Mkdir(local, 0o700))
	require.NoError(t, os.Mkdir(share, 0o700))
	for _, dir := range []string{local, share} {
		raw, err := os.ReadFile(testFile(t, "new_bvn.json"))
		require.NoError(t, err)
		require.NoError(t, os.WriteFile(filepath.Join(dir, "new_bvn.json"), raw, 0o600))
	}
	link := filepath.Join(root, "backups")
	if err := os.Symlink(local, link); err != nil {
		t.Skipf("cannot create a link here: %v", err)
	}

	b := New()
	t.Cleanup(b.Reset)
	ins, _, err := b.AddInputs(ctx, []string{filepath.Join(link, "new_bvn.json")})
	require.NoError(t, err)
	require.NoError(t, b.SetMnemonic(ctx, ins[0].ID, []byte(mmNewBvn)))

	fakeShare(t, share)
	require.NoError(t, os.Remove(link))
	require.NoError(t, os.Symlink(share, link))
	_, _, err = b.Verify(ctx)
	assert.Equal(t, protocol.CodeBadPath, opCode(t, err))
}
