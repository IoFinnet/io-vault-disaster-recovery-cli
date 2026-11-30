// Copyright (C) 2021 io finnet group, inc.
// SPDX-License-Identifier: AGPL-3.0-or-later
// Full license text available in LICENSE file in repository root.

package ui

import (
	"io"
	"strings"
	"testing"

	"github.com/charmbracelet/huh"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// runText feeds raw terminal input to a phrase field, without bracketed paste unless the input has it.
func runText(t *testing.T, in string) string {
	t.Helper()
	form := newForm(huh.NewGroup(huh.NewText().Key("phrase"))).
		WithInput(strings.NewReader(in)).
		WithOutput(io.Discard)
	require.NoError(t, form.Run())
	return form.GetString("phrase")
}

// BIP39 words that are also key names must be entered as text, not acted on as key presses.
func TestNewForm_PhraseWordsThatAreKeyNames(t *testing.T) {
	for _, word := range []string{"end", "enter", "home", "left", "right"} {
		t.Run(word, func(t *testing.T) {
			phrase := "abandon " + word + " ability able"
			assert.Equal(t, phrase, runText(t, phrase+"\r"))
		})
	}
}

// readsReader returns one part per Read, like a terminal that delivers input in several reads.
type readsReader struct{ parts []string }

func (r *readsReader) Read(p []byte) (int, error) {
	if len(r.parts) == 0 {
		return 0, io.EOF
	}
	n := copy(p, r.parts[0])
	r.parts = r.parts[1:]
	return n, nil
}

// A read can end inside a word, so the start of "endorse" arrives on its own as "end".
func TestNewForm_WordSplitAcrossReads(t *testing.T) {
	form := newForm(huh.NewGroup(huh.NewText().Key("phrase"))).
		WithInput(&readsReader{parts: []string{"abandon end", "orse ability", "\r"}}).
		WithOutput(io.Discard)
	require.NoError(t, form.Run())
	assert.Equal(t, "abandon endorse ability", form.GetString("phrase"))
}

func TestNewForm_KeyPressesStillWork(t *testing.T) {
	tests := []struct {
		name string
		in   string
		want string
	}{
		{"bracketed paste", "\x1b[200~abandon home ability\x1b[201~\r", "abandon home ability"},
		{"backspace", "abandon abilityy\x7f\r", "abandon ability"},
		{"home key", "ability\x1b[Habandon \r", "abandon ability"},
		{"left arrow", "abandon ability\x1b[D\x1b[D\x1b[D\x1b[D\x1b[D\x1b[D\x1b[D\x1b[D \r", "abandon  ability"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, runText(t, tt.in))
		})
	}
}

// The private key path and transaction forms use single-line inputs, which insert text separately
// from the phrase's multi-line field.
func TestNewForm_InputKeepsKeyNameWords(t *testing.T) {
	const want = "/keys/vault home key.pem"
	for _, in := range []string{want + "\r", "\x1b[200~" + want + "\x1b[201~\r"} {
		var path string
		form := newForm(huh.NewGroup(huh.NewInput().Value(&path))).
			WithInput(strings.NewReader(in)).
			WithOutput(io.Discard)
		require.NoError(t, form.Run())
		assert.Equal(t, want, path)
	}
}

func TestNewForm_SelectNavigation(t *testing.T) {
	var chosen string
	form := newForm(huh.NewGroup(huh.NewSelect[string]().
		Options(huh.NewOption("a", "a"), huh.NewOption("b", "b"), huh.NewOption("c", "c")).
		Value(&chosen))).
		WithInput(strings.NewReader("j\x1b[B\r")).
		WithOutput(io.Discard)
	require.NoError(t, form.Run())
	assert.Equal(t, "c", chosen)
}
