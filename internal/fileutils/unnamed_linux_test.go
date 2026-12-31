// Copyright (C) 2026 io finnet group, inc.
// SPDX-License-Identifier: AGPL-3.0-or-later
// Full license text available in LICENSE file in repository root.

package fileutils

import (
	"bufio"
	"errors"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// requireUnnamed skips the test where the filesystem holding dir has no unnamed files.
func requireUnnamed(t *testing.T, dir string) {
	t.Helper()
	f, err := openUnnamed(dir, PermissionOwnerRW)
	if err != nil {
		t.Skipf("no unnamed files on this filesystem: %v", err)
	}
	_ = f.Close()
}

// While the export is written it has no name: nothing is in the folder until it is complete.
func TestWriteToNewFileUnnamed(t *testing.T) {
	dir := t.TempDir()
	requireUnnamed(t, dir)
	var during []string
	writeHook = func(*os.File) error {
		during = onlyEntries(t, dir)
		return nil
	}
	t.Cleanup(func() { writeHook = nil })
	p := filepath.Join(dir, "wallet.json")
	require.NoError(t, WriteToNewFile(p, []byte("key material"), PermissionOwnerRW))
	require.Empty(t, during, "the export had a name while it was written")
	got, err := os.ReadFile(p)
	require.NoError(t, err)
	require.Equal(t, "key material", string(got))
	require.Equal(t, []string{"wallet.json"}, onlyEntries(t, dir))
}

// After RemovePartials (the process is ending on a signal) an export being written is not named.
func TestRemovePartialsDuringAnUnnamedWrite(t *testing.T) {
	allowWrites(t)
	dir := t.TempDir()
	requireUnnamed(t, dir)
	writeHook = func(*os.File) error {
		RemovePartials()
		return nil
	}
	t.Cleanup(func() { writeHook = nil })
	require.ErrorIs(t, WriteToNewFile(filepath.Join(dir, "wallet.json"), []byte("key material"), PermissionOwnerRW), ErrStopped)
	require.Empty(t, onlyEntries(t, dir))
}

// Where the filesystem has no unnamed files, the export goes through a named temporary file.
func TestWriteToNewFileWithoutUnnamedFiles(t *testing.T) {
	prev := openUnnamedFn
	openUnnamedFn = func(dir string, _ os.FileMode) (*os.File, error) {
		return nil, &os.PathError{Op: "open", Path: dir, Err: syscall.EOPNOTSUPP}
	}
	t.Cleanup(func() { openUnnamedFn = prev })
	dir := t.TempDir()
	var named []string
	writeHook = func(*os.File) error {
		named = onlyEntries(t, dir)
		return nil
	}
	t.Cleanup(func() { writeHook = nil })
	p := filepath.Join(dir, "wallet.json")
	require.NoError(t, WriteToNewFile(p, []byte("key material"), PermissionOwnerRW))
	require.Len(t, named, 1)
	require.True(t, strings.HasSuffix(named[0], PartialSuffix), named[0])
	require.Equal(t, []string{"wallet.json"}, onlyEntries(t, dir))
}

// killedWriterEnv makes the test binary write an export into the named folder and wait there
// halfway, for TestKilledWriterLeavesNoFile to kill it.
const killedWriterEnv = "FILEUTILS_TEST_KILLED_WRITER_DIR"

const killedWriterCanary = "CANARY-PLAINTEXT-KEY-FROM-A-KILLED-WRITER"

func TestKilledWriterHelper(t *testing.T) {
	dir := os.Getenv(killedWriterEnv)
	if dir == "" {
		t.Skip("run by TestKilledWriterLeavesNoFile")
	}
	writeHook = func(f *os.File) error {
		os.Stdout.WriteString("writing\n")
		time.Sleep(time.Minute)
		return errors.New("not killed")
	}
	_ = WriteToNewFile(filepath.Join(dir, "out_recovered.csv"), []byte(killedWriterCanary), PermissionOwnerRW)
	t.Fatal("not killed")
}

// A writer killed outright (SIGKILL, which no handler sees) halfway through an export leaves no
// file holding the data, and the next write into that folder works.
func TestKilledWriterLeavesNoFile(t *testing.T) {
	if os.Getenv(killedWriterEnv) != "" {
		t.Skip("in the helper")
	}
	out := t.TempDir()
	requireUnnamed(t, out)

	cmd := exec.Command(os.Args[0], "-test.run=^TestKilledWriterHelper$")
	cmd.Env = append(os.Environ(), killedWriterEnv+"="+out)
	stdout, err := cmd.StdoutPipe()
	require.NoError(t, err)
	require.NoError(t, cmd.Start())
	t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })
	sc := bufio.NewScanner(stdout)
	ready := false
	for sc.Scan() {
		if sc.Text() == "writing" {
			ready = true
			break
		}
	}
	require.True(t, ready, "the writer did not start")
	require.NoError(t, cmd.Process.Signal(syscall.SIGKILL))
	_ = cmd.Wait()

	require.NoError(t, WriteToNewFile(filepath.Join(out, "out_recovered.csv"), []byte("second run"), PermissionOwnerRW))
	require.Equal(t, []string{"out_recovered.csv"}, onlyEntries(t, out))
	require.NoError(t, filepath.WalkDir(out, func(path string, d fs.DirEntry, err error) error {
		if err != nil || !d.Type().IsRegular() {
			return err
		}
		raw, err := os.ReadFile(path)
		require.NoError(t, err)
		require.NotContains(t, string(raw), killedWriterCanary, "%s holds the killed writer's data", path)
		return nil
	}))
}
