// Copyright (C) 2021 io finnet group, inc.
// SPDX-License-Identifier: AGPL-3.0-or-later
// Full license text available in LICENSE file in repository root.

package ui

import (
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

// promptsActive counts the interactive prompts running now.
var promptsActive atomic.Int32

// PromptActive reports whether an interactive prompt is running. A prompt handles Ctrl-C and
// SIGTERM itself: it stops and restores the terminal, and the run then ends normally.
func PromptActive() bool { return promptsActive.Load() > 0 }

// runPrompt runs a form, counted in PromptActive.
func runPrompt(f *huh.Form) error {
	promptsActive.Add(1)
	defer promptsActive.Add(-1)
	return f.Run()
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
