// Copyright (C) 2026 io finnet group, inc.
// SPDX-License-Identifier: AGPL-3.0-or-later
// Full license text available in LICENSE file in repository root.

package tempdir

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// useBase points the package at a fresh directory for one test.
func useBase(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	orig := base
	base = func() string { return dir }
	mu.Lock()
	closed = false
	mu.Unlock()
	t.Cleanup(func() {
		_ = Cleanup()
		base = orig
		mu.Lock()
		closed = false
		mu.Unlock()
	})
	return dir
}

// deadPID returns the id of a process that has already exited.
func deadPID(t *testing.T) int {
	t.Helper()
	if runtime.GOOS == "windows" {
		// Windows reuses process ids quickly, but they are always multiples of 4.
		return 1<<30 + 1
	}
	cmd := exec.Command(os.Args[0], "-test.run=^$")
	require.NoError(t, cmd.Run())
	return cmd.ProcessState.Pid()
}

func TestRootIsPrivateAndCleanedUp(t *testing.T) {
	b := useBase(t)
	r, err := Root()
	require.NoError(t, err)
	require.True(t, strings.HasPrefix(filepath.Base(r), Prefix+strconv.Itoa(os.Getpid())+"-"))
	require.Equal(t, b, filepath.Dir(r))
	if runtime.GOOS != "windows" {
		fi, err := os.Stat(r)
		require.NoError(t, err)
		require.Equal(t, os.FileMode(0o700), fi.Mode().Perm())
	}
	again, err := Root()
	require.NoError(t, err)
	require.Equal(t, r, again, "one directory per run")

	sub, err := MkdirTemp("zip-")
	require.NoError(t, err)
	require.Equal(t, r, filepath.Dir(sub))
	require.NoError(t, os.WriteFile(filepath.Join(sub, "backup.json"), []byte("{}"), 0o600))

	require.NoError(t, Cleanup())
	_, err = os.Stat(r)
	require.ErrorIs(t, err, os.ErrNotExist)
	require.NoError(t, Cleanup(), "a second cleanup is harmless")

	_, err = MkdirTemp("late-")
	require.ErrorIs(t, err, ErrClosed, "a directory came back after Cleanup")
	left, _ := filepath.Glob(filepath.Join(b, Prefix+"*"))
	require.Empty(t, left)
}

func TestSweepStale(t *testing.T) {
	b := useBase(t)
	mk := func(name string, age time.Duration, marker bool) string {
		p := filepath.Join(b, name)
		require.NoError(t, os.MkdirAll(filepath.Join(p, "inner"), 0o700))
		require.NoError(t, os.WriteFile(filepath.Join(p, "inner", "canary"), []byte("CANARY"), 0o600))
		if marker {
			require.NoError(t, os.WriteFile(filepath.Join(p, MarkerName), nil, 0o600))
		}
		if age > 0 {
			old := time.Now().Add(-age)
			require.NoError(t, os.Chtimes(p, old, old))
		}
		return p
	}
	session := func(pid int, suffix string) string {
		return Prefix + strconv.Itoa(pid) + "-" + suffix
	}
	dead := deadPID(t)
	stale := mk(session(dead, "00000000000000aa"), 0, true)
	mine := mk(session(os.Getpid(), "00000000000000bb"), 0, true)
	parent := mk(session(os.Getppid(), "00000000000000cc"), 0, true)
	// A live process id on a day-old directory: the id was reused, the run is long gone.
	reused := mk(session(os.Getppid(), "00000000000000dd"), 48*time.Hour, true)
	oldLegacy := mk("vault-recovery-zip-123", 48*time.Hour, false)
	newLegacy := mk("vault-recovery-bundle-456", time.Minute, false)
	// Directories that only look like the tool's, with something in them: never touched.
	lookalikes := []string{
		mk("something-else", 48*time.Hour, false),
		mk(Prefix+"notapid", 48*time.Hour, false),
		mk(session(dead, "notes"), 48*time.Hour, true),
		// Upper-case hex. Not "...AA": on a case-insensitive filesystem (Windows, macOS) that is
		// the stale directory above.
		mk(session(dead, "00000000000000AB"), 48*time.Hour, true),
		mk(session(dead, "00000000000000ee")+"-x", 48*time.Hour, true),
		mk("vault-recovery-zip-backups", 48*time.Hour, false),
		mk("vault-recovery-web-export-old", 48*time.Hour, false),
		mk("vault-recovery-zip-123-copy", 48*time.Hour, false),
		// The exact name, but no marker: not made by this tool.
		mk(session(dead, "00000000000000ff"), 48*time.Hour, false),
	}
	// The exact name, no marker and empty: a run killed before it wrote the marker.
	empty := filepath.Join(b, session(dead, "0000000000000011"))
	require.NoError(t, os.Mkdir(empty, 0o700))

	removed, errs := SweepStale()
	require.Empty(t, errs)
	require.ElementsMatch(t, []string{filepath.Base(stale), filepath.Base(oldLegacy), filepath.Base(reused), filepath.Base(empty)}, removed)
	for _, p := range []string{stale, oldLegacy, reused, empty} {
		_, err := os.Stat(p)
		require.ErrorIs(t, err, os.ErrNotExist, p)
	}
	for _, p := range append([]string{mine, parent, newLegacy}, lookalikes...) {
		got, err := os.ReadFile(filepath.Join(p, "inner", "canary"))
		require.NoError(t, err, "%s was removed", p)
		require.Equal(t, "CANARY", string(got), p)
	}
}

// The directory Root makes is one SweepStale recognises: its exact name and the marker.
func TestRootIsRecognisedBySweep(t *testing.T) {
	useBase(t)
	r, err := Root()
	require.NoError(t, err)
	require.True(t, sessionName.MatchString(filepath.Base(r)), filepath.Base(r))
	require.True(t, hasMarker(r))
}

func TestSessionPID(t *testing.T) {
	for name, want := range map[string]int{
		Prefix + "42-0123456789abcdef":   42,
		Prefix + "42":                    0,
		Prefix + "42-abcd":               0,
		Prefix + "42-0123456789abcdef-x": 0,
		Prefix + "x-0123456789abcdef":    0,
		Prefix + "-1-0123456789abcdef":   0,
		Prefix + "042-0123456789abcdef":  0,
	} {
		got, ok := sessionPID(name)
		require.Equal(t, want, got, name)
		require.Equal(t, want != 0, ok, name)
	}
}
