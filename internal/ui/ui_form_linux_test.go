// Copyright (C) 2026 io finnet group, inc.
// SPDX-License-Identifier: AGPL-3.0-or-later
// Full license text available in LICENSE file in repository root.

package ui

import (
	"fmt"
	"os"
	"syscall"
	"testing"

	"github.com/charmbracelet/x/term"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

// openPTY opens a pseudo-terminal pair and returns its terminal side.
func openPTY(t *testing.T) *os.File {
	t.Helper()
	m, err := os.OpenFile("/dev/ptmx", os.O_RDWR, 0)
	if err != nil {
		t.Skipf("no pseudo-terminals: %v", err)
	}
	t.Cleanup(func() { m.Close() })
	require.NoError(t, unix.IoctlSetPointerInt(int(m.Fd()), unix.TIOCSPTLCK, 0))
	n, err := unix.IoctlGetInt(int(m.Fd()), unix.TIOCGPTN)
	require.NoError(t, err)
	s, err := os.OpenFile(fmt.Sprintf("/dev/pts/%d", n), os.O_RDWR|syscall.O_NOCTTY, 0)
	require.NoError(t, err)
	t.Cleanup(func() { s.Close() })
	return s
}

func canonical(t *testing.T, f *os.File) bool {
	t.Helper()
	tio, err := unix.IoctlGetTermios(int(f.Fd()), unix.TCGETS)
	require.NoError(t, err)
	return tio.Lflag&unix.ICANON != 0 && tio.Lflag&unix.ECHO != 0
}

// A signal during a prompt puts the prompt's terminal back in its normal mode, now and again
// right before the process exits.
func TestInterruptRestoresThePromptTerminal(t *testing.T) {
	resetInterrupt(t)
	tty := openPTY(t)
	require.True(t, canonical(t, tty))

	promptMu.Lock()
	promptsActive = 1
	promptTTY, savedTerm = tty, nil
	st, err := term.GetState(tty.Fd())
	require.NoError(t, err)
	savedTerm = st
	promptMu.Unlock()
	_, err = term.MakeRaw(tty.Fd()) // what the prompt does
	require.NoError(t, err)
	require.False(t, canonical(t, tty))

	restore := Interrupt(15)
	require.NotNil(t, restore)
	require.True(t, canonical(t, tty), "Interrupt left the terminal raw")

	_, err = term.MakeRaw(tty.Fd()) // a prompt that was still starting
	require.NoError(t, err)
	restore()
	require.True(t, canonical(t, tty), "the second restore left the terminal raw")
}
