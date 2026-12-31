// Copyright (C) 2021 io finnet group, inc.
// SPDX-License-Identifier: AGPL-3.0-or-later
// Full license text available in LICENSE file in repository root.

package sidecar_test

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"testing"

	"github.com/IoFinnet/io-vault-disaster-recovery-cli/internal/sidecar"
)

// TakeStdout changes the process's own streams, so it runs in a child: this test binary again,
// told by an environment variable to act as the child.
func TestTakeStdoutLeavesStdoutToResponses(t *testing.T) {
	if os.Getenv("SIDECAR_TAKE_STDOUT_CHILD") == "1" {
		kept := os.Stdout // as a package that keeps os.Stdout from its init
		out := sidecar.TakeStdout()
		fmt.Print("printed ")
		_, _ = kept.WriteString("kept ")
		_, _ = os.NewFile(1, "fd1").WriteString("fd1 ") // as cgo or a child process would
		_, _ = out.WriteString("response")
		os.Exit(0)
	}

	cmd := exec.Command(os.Args[0], "-test.run=^TestTakeStdoutLeavesStdoutToResponses$")
	cmd.Env = append(os.Environ(), "SIDECAR_TAKE_STDOUT_CHILD=1")
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Run(); err != nil {
		t.Fatalf("child: %v; stderr: %s", err, stderr.String())
	}
	if runtime.GOOS == "windows" {
		// Only the os.Stdout variable is swapped on Windows; a file kept from before, or fd 1
		// itself, still reaches stdout.
		if bytes.Contains(stdout.Bytes(), []byte("printed")) {
			t.Fatalf("fmt.Print reached stdout: %q", stdout.String())
		}
		return
	}
	if got := stdout.String(); got != "response" {
		t.Fatalf("stdout = %q, want only the response", got)
	}
	for _, s := range []string{"printed", "kept", "fd1"} {
		if !bytes.Contains(stderr.Bytes(), []byte(s)) {
			t.Errorf("%q did not reach stderr: %q", s, stderr.String())
		}
	}
}
