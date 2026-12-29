// Copyright (C) 2021 io finnet group, inc.
// SPDX-License-Identifier: AGPL-3.0-or-later
// Full license text available in LICENSE file in repository root.

package ui

import (
	"context"
	"io"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/charmbracelet/huh"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// runForm feeds raw terminal input to a form, without bracketed paste unless the input has it.
// Accessible mode is off because huh turns it on for TERM=dumb, and it reads stdin instead.
func runForm(t *testing.T, group *huh.Group, in io.Reader) *huh.Form {
	t.Helper()
	form := newForm(group).WithAccessible(false).WithInput(in).WithOutput(io.Discard)
	require.NoError(t, form.Run())
	return form
}

func runText(t *testing.T, in string) string {
	t.Helper()
	return runForm(t, huh.NewGroup(huh.NewText().Key("phrase")), strings.NewReader(in)).GetString("phrase")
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
	form := runForm(t, huh.NewGroup(huh.NewText().Key("phrase")),
		&readsReader{parts: []string{"abandon end", "orse ability", "\r"}})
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

// The private key path prompt uses a single-line input, which inserts text separately
// from the phrase's multi-line field.
func TestNewForm_InputKeepsKeyNameWords(t *testing.T) {
	const want = "/keys/vault home key.pem"
	for _, in := range []string{want + "\r", "\x1b[200~" + want + "\x1b[201~\r"} {
		var path string
		runForm(t, huh.NewGroup(huh.NewInput().Value(&path)), strings.NewReader(in))
		assert.Equal(t, want, path)
	}
}

func TestNewForm_SelectNavigation(t *testing.T) {
	var chosen string
	runForm(t, huh.NewGroup(huh.NewSelect[string]().
		Options(huh.NewOption("a", "a"), huh.NewOption("b", "b"), huh.NewOption("c", "c")).
		Value(&chosen)), strings.NewReader("j\x1b[B\r"))
	assert.Equal(t, "c", chosen)
}

// Forms render to stderr like huh's default, so redirecting stdout neither hides the prompt nor
// captures the typed phrase.
func TestNewForm_RendersToStderr(t *testing.T) {
	stderrR, stderrW, err := os.Pipe()
	require.NoError(t, err)
	t.Cleanup(func() { _ = stderrR.Close() })
	stdoutR, stdoutW, err := os.Pipe()
	require.NoError(t, err)
	t.Cleanup(func() { _ = stdoutR.Close() })
	origStderr, origStdout := os.Stderr, os.Stdout
	os.Stderr, os.Stdout = stderrW, stdoutW
	defer func() { os.Stderr, os.Stdout = origStderr, origStdout }()

	readAll := func(r *os.File) <-chan string {
		ch := make(chan string, 1)
		go func() {
			b, _ := io.ReadAll(r)
			ch <- string(b)
		}()
		return ch
	}
	gotStderr, gotStdout := readAll(stderrR), readAll(stdoutR)

	form := newForm(huh.NewGroup(huh.NewText().Key("phrase"))).
		WithAccessible(false).
		WithInput(strings.NewReader("abandon ability\r"))
	runErr := form.Run()
	os.Stderr, os.Stdout = origStderr, origStdout
	require.NoError(t, stderrW.Close())
	require.NoError(t, stdoutW.Close())
	require.NoError(t, runErr)

	// The form can finish before its first frame, so only the terminal setup it writes is certain.
	assert.NotEmpty(t, <-gotStderr)
	assert.Empty(t, <-gotStdout)
}

// resetInterrupt restores the prompt state after a test that interrupted it.
func resetInterrupt(t *testing.T) {
	t.Cleanup(func() {
		promptMu.Lock()
		defer promptMu.Unlock()
		interrupted = 0
		promptCtx, cancelPrompts = context.WithCancel(context.Background())
	})
}

func vaultPicker(choice *string, in io.Reader) *huh.Form {
	return newForm(huh.NewGroup(huh.NewSelect[string]().Options(huh.NewOption("vault-a", "a")).Value(choice))).
		WithAccessible(false).WithInput(in).WithOutput(io.Discard)
}

// A signal while a prompt waits for input stops it with ErrInterrupted, without the selected
// answer, even for a signal the prompt library ignores (SIGHUP).
func TestRunPromptStopsOnASignal(t *testing.T) {
	for _, sig := range []int{1, 15} {
		t.Run(strconv.Itoa(sig), func(t *testing.T) { testRunPromptStopsOn(t, sig) })
	}
}

// For SIGTERM the prompt library would quit by itself on the real signal; this sends none, so the
// delayed cancel must stop the prompt.
func testRunPromptStopsOn(t *testing.T, sig int) {
	resetInterrupt(t)
	in, w := io.Pipe() // never written: the prompt waits for input until it is stopped
	t.Cleanup(func() { w.Close() })
	choice := ""
	done := make(chan error, 1)
	go func() { done <- runPrompt(vaultPicker(&choice, in)) }()

	require.Eventually(t, func() bool {
		promptMu.Lock()
		defer promptMu.Unlock()
		return promptsActive == 1
	}, 5*time.Second, 10*time.Millisecond, "the prompt counts as running")
	require.True(t, Interrupt(sig))
	select {
	case err := <-done:
		require.ErrorIs(t, err, ErrInterrupted)
	case <-time.After(5 * time.Second):
		t.Fatal("the prompt kept running after the signal")
	}
	require.Equal(t, sig, InterruptSignal())
}

// After a signal no prompt starts, and the first signal is the one kept.
func TestRunPromptAfterASignal(t *testing.T) {
	resetInterrupt(t)
	choice := ""
	require.NoError(t, runPrompt(vaultPicker(&choice, strings.NewReader("\r"))), "a normal submit")
	require.Equal(t, "a", choice)

	require.False(t, Interrupt(15), "no prompt was running")
	in := &countingReader{r: strings.NewReader("\r")}
	require.ErrorIs(t, runPrompt(vaultPicker(&choice, in)), ErrInterrupted)
	require.Zero(t, in.reads, "the prompt must not run")
	Interrupt(2)
	require.Equal(t, 15, InterruptSignal())
}

type countingReader struct {
	r     io.Reader
	reads int
}

func (c *countingReader) Read(p []byte) (int, error) { c.reads++; return c.r.Read(p) }
