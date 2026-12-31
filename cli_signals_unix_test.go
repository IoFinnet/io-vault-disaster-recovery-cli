// Copyright (C) 2026 io finnet group, inc.
// SPDX-License-Identifier: AGPL-3.0-or-later
// Full license text available in LICENSE file in repository root.

//go:build !windows

package main

import (
	"bufio"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/IoFinnet/io-vault-disaster-recovery-cli/internal/fileutils"
	"github.com/IoFinnet/io-vault-disaster-recovery-cli/internal/tempdir"
	"github.com/stretchr/testify/require"
)

// signalRun is the CLI running as a subprocess, with its temporary directory in tmp.
type signalRun struct {
	cmd   *exec.Cmd
	lines chan string
	done  chan struct{}
	tmp   string
}

// startCLI starts the CLI in dir with the system temporary directory pointed at tmp, stdin from
// an empty file and its output read line by line. With nohup set it runs under nohup, which
// starts it with SIGHUP ignored.
func startCLI(t *testing.T, nohup bool, dir, tmp string, args ...string) *signalRun {
	t.Helper()
	exe, err := os.Executable()
	require.NoError(t, err)
	stdin, err := os.Open(os.DevNull)
	require.NoError(t, err)
	t.Cleanup(func() { stdin.Close() })

	cmd := exec.Command(exe, args...)
	if nohup {
		path, err := exec.LookPath("nohup")
		if err != nil {
			t.Skip("no nohup here")
		}
		// nohup replaces itself with the CLI, which keeps its process id.
		cmd = exec.Command(path, append([]string{exe}, args...)...)
	}
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), runCLIEnv+"=1", "TMPDIR="+tmp)
	cmd.Stdin = stdin
	out, err := cmd.StdoutPipe()
	require.NoError(t, err)
	cmd.Stderr = cmd.Stdout
	require.NoError(t, cmd.Start())
	r := &signalRun{cmd: cmd, lines: make(chan string, 1000), done: make(chan struct{}), tmp: tmp}
	go func() {
		sc := bufio.NewScanner(out)
		for sc.Scan() {
			select {
			case r.lines <- sc.Text():
			default:
			}
		}
		_ = cmd.Wait()
		close(r.done)
	}()
	t.Cleanup(func() {
		select {
		case <-r.done:
		default:
			_ = cmd.Process.Kill()
			<-r.done
		}
	})
	return r
}

// waitForLine waits until the CLI prints a line containing want.
func (r *signalRun) waitForLine(t *testing.T, want string) {
	t.Helper()
	timeout := time.After(60 * time.Second)
	for {
		select {
		case l := <-r.lines:
			if strings.Contains(l, want) {
				return
			}
		case <-r.done:
			t.Fatalf("the CLI ended before printing %q", want)
		case <-timeout:
			t.Fatalf("the CLI did not print %q", want)
		}
	}
}

// requireKilledBy waits for the CLI to end and checks that the signal ended it, not an exit, and
// that its temporary directory is gone.
func (r *signalRun) requireKilledBy(t *testing.T, sig syscall.Signal) {
	t.Helper()
	select {
	case <-r.done:
	case <-time.After(30 * time.Second):
		t.Fatal("the CLI did not end after the signal")
	}
	ws, ok := r.cmd.ProcessState.Sys().(syscall.WaitStatus)
	require.True(t, ok)
	require.True(t, ws.Signaled(), "the CLI exited with %d instead of being ended by %v", ws.ExitStatus(), sig)
	require.Equal(t, sig, ws.Signal())
	left, err := filepath.Glob(filepath.Join(r.tmp, tempdir.Prefix+"*"))
	require.NoError(t, err)
	require.Empty(t, left, "the temporary directory was left behind")
}

// requireTempDir checks that the run's temporary directory exists, so its removal means something.
func (r *signalRun) requireTempDir(t *testing.T) {
	t.Helper()
	left, err := filepath.Glob(filepath.Join(r.tmp, tempdir.Prefix+"*"))
	require.NoError(t, err)
	require.Len(t, left, 1, "the run has no temporary directory yet")
}

// startBlockedRecovery starts a recovery from a Virtual Signer bundle (extracted into the run's
// temporary directory) whose HD addresses CSV is a named pipe, and returns once the CLI is
// reading it: it then waits there with the temporary directory in place.
func startBlockedRecovery(t *testing.T, nohup bool) (*signalRun, string) {
	t.Helper()
	work, tmp := t.TempDir(), t.TempDir()
	zipPath, privPEM, _ := oneVaultBundle(t, work, nil)
	require.NoError(t, os.WriteFile(filepath.Join(work, "vs_priv.pem"), privPEM, 0o600))
	fifo := filepath.Join(work, "addresses.csv")
	require.NoError(t, syscall.Mkfifo(fifo, 0o600))

	r := startCLI(t, nohup, work, tmp, "-keys", "vs_priv.pem", "-vault-id", bundleVaultID,
		"-addresses-csv", "addresses.csv", filepath.Base(zipPath))
	// Opening the pipe for writing returns once the CLI has opened it for reading. Keeping it
	// open without writing leaves the CLI waiting for the CSV.
	opened := make(chan *os.File, 1)
	go func() {
		w, err := os.OpenFile(fifo, os.O_WRONLY, 0)
		if err == nil {
			opened <- w
		}
	}()
	select {
	case w := <-opened:
		t.Cleanup(func() { w.Close() })
	case <-r.done:
		t.Fatal("the CLI ended before reading the addresses CSV")
	case <-time.After(60 * time.Second):
		t.Fatal("the CLI did not open the addresses CSV")
	}
	return r, work
}

// A signal in the middle of a CLI run removes the temporary directory, leaves no partial export,
// and ends the process with that signal, as it would have without the cleanup: a calling script
// or supervisor sees the real cause.
func TestCLI_SignalCleansUpAndEndsWithTheSignal(t *testing.T) {
	for _, sig := range []syscall.Signal{syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP} {
		t.Run(sig.String(), func(t *testing.T) {
			r, work := startBlockedRecovery(t, false)
			r.requireTempDir(t)
			require.NoError(t, r.cmd.Process.Signal(sig))
			r.requireKilledBy(t, sig)
			for _, e := range mustReadDir(t, work) {
				require.False(t, strings.HasSuffix(e, fileutils.PartialSuffix), "a partial export file was left behind: %s", e)
			}
		})
	}
}

// requireStillRunning checks that the CLI has not ended within a short while.
func (r *signalRun) requireStillRunning(t *testing.T, after string) {
	t.Helper()
	select {
	case <-r.done:
		t.Fatalf("the CLI ended after %s", after)
	case <-time.After(500 * time.Millisecond):
	}
}

// Under nohup SIGHUP stays ignored, in the command line and in browser UI mode.
func TestCLI_IgnoredSIGHUPStaysIgnored(t *testing.T) {
	t.Run("command line", func(t *testing.T) {
		r, _ := startBlockedRecovery(t, true)
		require.NoError(t, r.cmd.Process.Signal(syscall.SIGHUP))
		r.requireStillRunning(t, "an ignored SIGHUP")
		require.NoError(t, r.cmd.Process.Signal(syscall.SIGTERM))
		r.requireKilledBy(t, syscall.SIGTERM)
	})
	t.Run("browser UI", func(t *testing.T) {
		r := startBrowserUI(t, true)
		require.NoError(t, r.cmd.Process.Signal(syscall.SIGHUP))
		r.requireStillRunning(t, "an ignored SIGHUP")
		require.NoError(t, r.cmd.Process.Signal(syscall.SIGTERM))
		r.requireKilledBy(t, syscall.SIGTERM)
	})
}

// In browser UI mode Ctrl-C stops the server, removes the temporary directory and ends the
// process with SIGINT.
func TestCLI_BrowserUIEndsWithTheSignal(t *testing.T) {
	r := startBrowserUI(t, false)
	r.requireTempDir(t)
	require.NoError(t, r.cmd.Process.Signal(syscall.SIGINT))
	r.requireKilledBy(t, syscall.SIGINT)
}

// startBrowserUI starts the browser UI without a browser, on a free port, and returns once it
// is serving.
func startBrowserUI(t *testing.T, nohup bool) *signalRun {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	port := l.Addr().(*net.TCPAddr).Port
	require.NoError(t, l.Close())
	r := startCLI(t, nohup, t.TempDir(), t.TempDir(), "-web", "-nobrowser", "-port", strconv.Itoa(port))
	r.waitForLine(t, "Browser interface is running")
	return r
}
