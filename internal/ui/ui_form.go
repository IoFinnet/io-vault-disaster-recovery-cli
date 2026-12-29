// Copyright (C) 2021 io finnet group, inc.
// SPDX-License-Identifier: AGPL-3.0-or-later
// Full license text available in LICENSE file in repository root.

package ui

import (
	"context"
	"errors"
	"os"
	"sync"
	"time"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/huh"
)

// newForm builds a huh form whose text is never mistaken for a key press. huh's WithProgramOptions
// replaces the form's tea options rather than adding to them, including huh's default of rendering
// to stderr, so that default is set again here: with stdout redirected, the prompt must stay on the
// terminal and the phrase must stay out of the redirected output. Calling WithProgramOptions on the
// result drops both, so set any further options with WithInput, WithOutput and the like.
func newForm(groups ...*huh.Group) *huh.Form {
	return huh.NewForm(groups...).WithProgramOptions(tea.WithFilter(runesAsText), tea.WithOutput(os.Stderr))
}

// Prompt state, shared with the signal handler. Everything is under promptMu, so a signal and a
// prompt starting or ending are always seen in one order: a signal either finds the prompt running
// (and stops it), or comes before it (and the prompt never starts), or after it (and the handler
// ends the process).
var (
	promptMu      sync.Mutex
	promptsActive int
	interrupted   int
	// promptCtx is cancelled by the first signal; every prompt runs with it.
	promptCtx, cancelPrompts = context.WithCancel(context.Background())
)

// ErrInterrupted is returned by a prompt that was running, or about to start, when SIGINT, SIGTERM
// or SIGHUP arrived. Without it the prompt library would treat SIGINT and SIGTERM as a normal quit
// and hand back whatever was selected.
var ErrInterrupted = errors.New("interrupted")

// Interrupt records that signal sig arrived, stops any running prompt (it restores the terminal
// and returns ErrInterrupted) and keeps any later prompt from starting. It reports whether a
// prompt was running: if so, the run ends through its normal error path and cleanup, and the
// caller must not exit; if not, the caller handles the signal itself.
func Interrupt(sig int) (promptRunning bool) {
	promptMu.Lock()
	defer promptMu.Unlock()
	if interrupted == 0 {
		interrupted = sig
	}
	if sig == sigINT || sig == sigTERM {
		// Bubble Tea quits by itself on these. Cancelling its context at the same moment can hang
		// it (v1.1.1 sends its quit message without watching the context, and its shutdown waits
		// for that send), so cancel only if it has not quit a second later: the prompt may have
		// started too late to see the signal.
		time.AfterFunc(time.Second, cancelPrompts)
	} else {
		cancelPrompts()
	}
	return promptsActive > 0
}

// The signals Bubble Tea handles itself, by number.
const (
	sigINT  = 2
	sigTERM = 15
)

// InterruptSignal returns the signal number Interrupt recorded first, or 0.
func InterruptSignal() int {
	promptMu.Lock()
	defer promptMu.Unlock()
	return interrupted
}

// runPrompt runs a form unless a signal has arrived. If one arrives while it runs, it returns
// ErrInterrupted whatever the form returned.
func runPrompt(f *huh.Form) error {
	promptMu.Lock()
	if interrupted != 0 {
		promptMu.Unlock()
		return ErrInterrupted
	}
	promptsActive++
	promptMu.Unlock()

	err := f.RunWithContext(promptCtx)

	promptMu.Lock()
	promptsActive--
	sig := interrupted
	promptMu.Unlock()
	if sig != 0 {
		return ErrInterrupted
	}
	return err
}

// runesAsText marks multi-rune key events as pastes. Without bracketed paste, Bubble Tea on Unix
// reports a word that arrives in one read (a paste, a password manager, fast typing) as a single
// key event, and key bindings match by string: the phrase word "end" would then press End. Pastes
// never match bindings and still insert their runes. A real key press is a single rune or a named
// key, so it is left alone.
func runesAsText(_ tea.Model, msg tea.Msg) tea.Msg {
	if k, ok := msg.(tea.KeyMsg); ok && k.Type == tea.KeyRunes && len(k.Runes) > 1 {
		k.Paste = true
		return k
	}
	return msg
}
