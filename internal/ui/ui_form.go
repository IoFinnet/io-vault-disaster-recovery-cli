// Copyright (C) 2021 io finnet group, inc.
// SPDX-License-Identifier: AGPL-3.0-or-later
// Full license text available in LICENSE file in repository root.

package ui

import (
	"errors"
	"fmt"
	"os"
	"sync"

	"github.com/charmbracelet/x/term"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/huh"
)

// newForm builds a huh form whose text is never mistaken for a key press. huh's WithProgramOptions
// replaces the form's tea options rather than adding to them, including huh's default of rendering
// to stderr, so that default is set again here: with stdout redirected, the prompt must stay on the
// terminal and the phrase must stay out of the redirected output. Calling WithProgramOptions on the
// result drops both, so set any further options with WithInput, WithOutput and the like.
func newForm(groups ...*huh.Group) *huh.Form {
	return huh.NewForm(groups...).WithProgramOptions(tea.WithFilter(runesAsText), tea.WithOutput(os.Stderr),
		tea.WithoutSignalHandler())
}

// Prompt state, shared with the signal handler. Everything is under promptMu, so a signal and a
// prompt starting or ending are always seen in one order: a signal either finds a prompt running
// (the handler restores the terminal and ends the process while the prompt still waits), or comes
// before it (the prompt never starts), or after it (the prompt's caller gets ErrInterrupted, or the
// handler ends the process).
//
// Prompts ignore signals themselves (tea.WithoutSignalHandler) and are never stopped from outside:
// in Bubble Tea v1.1.1 both its own signal handling and cancelling its context can hang the
// program with the terminal left raw.
var (
	promptMu      sync.Mutex
	promptsActive int
	interrupted   int
	// promptTTY is the terminal the running prompt reads (stdin, or the terminal Bubble Tea opens
	// when stdin is redirected), and savedTerm its state before the prompt made it raw.
	promptTTY *os.File
	savedTerm *term.State
)

// ErrInterrupted is returned by a prompt that was about to start, or was submitted, when SIGINT,
// SIGTERM or SIGHUP arrived.
var ErrInterrupted = errors.New("interrupted")

// Interrupt records that signal sig arrived and keeps any later prompt from starting or returning
// an answer. If a prompt is running, it puts the terminal back as it was before the prompt and
// returns a function that does so again; the caller must then end the process without returning
// to the prompt, and call that function right before exiting (the prompt may still have been
// setting the terminal up). In that case Interrupt keeps promptMu locked, so the prompt can never
// return. With no prompt running it returns nil.
func Interrupt(sig int) (restoreTerminal func()) {
	promptMu.Lock()
	if interrupted == 0 {
		interrupted = sig
	}
	if promptsActive == 0 {
		promptMu.Unlock()
		return nil
	}
	restorePromptTerminal()
	return restorePromptTerminal
}

// restorePromptTerminal puts the prompt's terminal back as it was before the prompt. Callers hold
// promptMu.
func restorePromptTerminal() {
	if promptTTY != nil && savedTerm != nil {
		_ = term.Restore(promptTTY.Fd(), savedTerm)
	}
	// Show the cursor and turn off focus reporting and bracketed paste, which the prompt enabled.
	fmt.Fprint(os.Stderr, "\x1b[?25h\x1b[?1004l\x1b[?2004l\r\n")
}

// terminalState returns the terminal a prompt will read, the way Bubble Tea picks it (stdin, or
// inputTTYName when stdin is redirected), and its current state; nil if there is none.
func terminalState() (*os.File, *term.State) {
	f := os.Stdin
	if !term.IsTerminal(f.Fd()) {
		var err error
		if f, err = os.OpenFile(inputTTYName, os.O_RDWR, 0); err != nil {
			return nil, nil
		}
	}
	st, err := term.GetState(f.Fd())
	if err != nil {
		if f != os.Stdin {
			_ = f.Close()
		}
		return nil, nil
	}
	return f, st
}

// InterruptSignal returns the signal number Interrupt recorded first, or 0.
func InterruptSignal() int {
	promptMu.Lock()
	defer promptMu.Unlock()
	return interrupted
}

// runPrompt runs a form unless a signal has arrived. If one arrives while it runs and the process
// has not ended yet, it returns ErrInterrupted instead of the answer.
func runPrompt(f *huh.Form) error {
	promptMu.Lock()
	if interrupted != 0 {
		promptMu.Unlock()
		return ErrInterrupted
	}
	promptsActive++
	promptTTY, savedTerm = terminalState()
	promptMu.Unlock()

	err := f.Run()

	promptMu.Lock()
	promptsActive--
	if promptTTY != nil && promptTTY != os.Stdin {
		_ = promptTTY.Close()
	}
	promptTTY, savedTerm = nil, nil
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
