// Copyright (C) 2021 io finnet group, inc.
// SPDX-License-Identifier: AGPL-3.0-or-later
// Full license text available in LICENSE file in repository root.

package ui

import (
	"errors"
	"os"
	"sync/atomic"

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

// promptsActive counts the interactive prompts running now; interrupted holds the signal number
// that arrived while one was running, or 0.
var (
	promptsActive atomic.Int32
	interrupted   atomic.Int32
)

// ErrInterrupted is returned by a prompt that was running when SIGINT, SIGTERM or SIGHUP arrived.
// The prompt library treats those as a normal quit and would hand back whatever was selected.
var ErrInterrupted = errors.New("interrupted")

// PromptActive reports whether an interactive prompt is running. A prompt stops on Ctrl-C and
// SIGTERM by itself and restores the terminal; see MarkInterrupted.
func PromptActive() bool { return promptsActive.Load() > 0 }

// MarkInterrupted records that signal sig arrived while a prompt was running, so the prompt
// returns ErrInterrupted instead of its answer.
func MarkInterrupted(sig int) { interrupted.CompareAndSwap(0, int32(sig)) }

// InterruptSignal returns the signal number MarkInterrupted recorded, or 0.
func InterruptSignal() int { return int(interrupted.Load()) }

// runPrompt runs a form, counted in PromptActive. If a signal arrived while it ran, it returns
// ErrInterrupted whatever the form returned.
func runPrompt(f *huh.Form) error {
	promptsActive.Add(1)
	err := f.Run()
	promptsActive.Add(-1)
	if InterruptSignal() != 0 {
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
