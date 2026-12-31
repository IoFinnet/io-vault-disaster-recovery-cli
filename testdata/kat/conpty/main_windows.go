// Copyright (C) 2021 io finnet group, inc.
// SPDX-License-Identifier: AGPL-3.0-or-later
// Full license text available in LICENSE file in repository root.

//go:build windows

// Command conpty runs a command inside a Windows pseudo console (ConPTY), types each phrase when
// the prompt for its file appears, and saves what the console showed. run-binary.py uses it on
// Windows, which has no pseudo-terminal for Python to drive, so the cases that need a typed
// phrase run there too, through the tool's real interactive prompt.
//
// As on Linux and macOS, the command's stdin and stderr (where the prompt is drawn) are on the
// terminal and its stdout goes to a file: the command runs as `cmd.exe /c "<command> > <file>"`
// inside the pseudo console.
//
//	conpty -phrases phrases.json -stdout out.txt -screen screen.txt -dir <dir> -- <command> [args]
//
// phrases.json is a list of [file name, phrase] pairs, typed in order. The exit code is the
// command's; 124 means a prompt never appeared or the command timed out, 125 another failure.
// Test tooling only: it is not part of the recovery tool.
package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"regexp"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

var ansi = regexp.MustCompile(`\x1b\[[0-9;?]*[A-Za-z]|\x1b\][^\x07\x1b]*(\x07|\x1b\\)`)

var (
	kernel32                      = windows.NewLazySystemDLL("kernel32.dll")
	procUpdateProcThreadAttribute = kernel32.NewProc("UpdateProcThreadAttribute")
)

func main() {
	phrasesPath := flag.String("phrases", "", "JSON list of [file name, phrase] pairs, typed in order")
	stdoutPath := flag.String("stdout", "", "file the command's stdout is redirected to")
	screenPath := flag.String("screen", "", "file the console output is written to")
	dir := flag.String("dir", "", "working directory of the command")
	timeout := flag.Duration("timeout", 3*time.Minute, "longest the command may run")
	flag.Parse()
	if *phrasesPath == "" || *stdoutPath == "" || *screenPath == "" || flag.NArg() == 0 {
		fmt.Fprintln(os.Stderr, "usage: conpty -phrases F -stdout F -screen F [-dir D] -- command [args]")
		os.Exit(125)
	}
	code, err := run(*phrasesPath, *stdoutPath, *screenPath, *dir, *timeout, flag.Args())
	if err != nil {
		fmt.Fprintln(os.Stderr, "conpty:", err)
		var e exitError
		if errors.As(err, &e) {
			os.Exit(int(e))
		}
		os.Exit(125)
	}
	os.Exit(code)
}

type exitError int

func (e exitError) Error() string { return fmt.Sprintf("exit %d", int(e)) }

func run(phrasesPath, stdoutPath, screenPath, dir string, timeout time.Duration, command []string) (int, error) {
	raw, err := os.ReadFile(phrasesPath)
	if err != nil {
		return 0, err
	}
	var phrases [][2]string
	if err := json.Unmarshal(raw, &phrases); err != nil {
		return 0, fmt.Errorf("%s: %w", phrasesPath, err)
	}

	line, err := cmdLine(command, stdoutPath)
	if err != nil {
		return 0, err
	}

	var inR, inW, outR, outW windows.Handle
	if err := windows.CreatePipe(&inR, &inW, nil, 0); err != nil {
		return 0, err
	}
	if err := windows.CreatePipe(&outR, &outW, nil, 0); err != nil {
		return 0, err
	}
	var console windows.Handle
	// A zero-sized terminal makes the prompt render nothing; give it a usual size.
	if err := windows.CreatePseudoConsole(windows.Coord{X: 120, Y: 40}, inR, outW, 0, &console); err != nil {
		return 0, fmt.Errorf("CreatePseudoConsole: %w", err)
	}
	// The pseudo console holds its own references to these two.
	windows.CloseHandle(inR)
	windows.CloseHandle(outW)

	// Drain the console output from the start: ConPTY stops when nobody reads it.
	var mu sync.Mutex
	var screen []byte
	readDone := make(chan struct{})
	go func() {
		defer close(readDone)
		buf := make([]byte, 64*1024)
		f := os.NewFile(uintptr(outR), "conpty-out")
		for {
			n, err := f.Read(buf)
			mu.Lock()
			screen = append(screen, buf[:n]...)
			mu.Unlock()
			if err != nil {
				return
			}
		}
	}()

	pi, err := start(console, line, dir)
	if err != nil {
		windows.ClosePseudoConsole(console)
		return 0, err
	}
	defer windows.CloseHandle(pi.Process)
	defer windows.CloseHandle(pi.Thread)

	in := os.NewFile(uintptr(inW), "conpty-in")
	pending := phrases
	seen := 0
	deadline := time.Now().Add(timeout)
	timedOut := false
	for {
		ev, _ := windows.WaitForSingleObject(pi.Process, 100)
		if ev == windows.WAIT_OBJECT_0 {
			break
		}
		if time.Now().After(deadline) {
			_ = windows.TerminateProcess(pi.Process, 124)
			timedOut = true
			break
		}
		if len(pending) == 0 {
			continue
		}
		mu.Lock()
		shown := string(screen[seen:])
		size := len(screen)
		mu.Unlock()
		// The console may move the cursor instead of printing spaces, so compare without them.
		prompt := squeeze(fmt.Sprintf("Mnemonics for %q", pending[0][0]))
		if strings.Contains(squeeze(ansi.ReplaceAllString(shown, "")), prompt) {
			// The prompt is drawn before the form takes keys: typing at once loses the first
			// characters. Wait until the console has been quiet for a moment.
			waitQuiet(&mu, &screen, 400*time.Millisecond, 5*time.Second)
			// From the second prompt on, the first chunk typed is lost: the previous form's
			// console reader is still waiting and takes it (bubbletea cannot cancel a console
			// read on Windows). Send one space first for it to take. If it reaches the new form
			// instead, the tool trims it from the phrase.
			if _, err := io.WriteString(in, " "); err != nil {
				break
			}
			time.Sleep(500 * time.Millisecond)
			// Typed as one paste, then Enter as its own key press, as run-binary.py does.
			if _, err := io.WriteString(in, pending[0][1]); err != nil {
				break
			}
			time.Sleep(200 * time.Millisecond)
			if _, err := io.WriteString(in, "\r"); err != nil {
				break
			}
			seen = size
			pending = pending[1:]
		}
	}

	var code uint32
	if err := windows.GetExitCodeProcess(pi.Process, &code); err != nil {
		code = 125
	}
	// Closing the pseudo console flushes and ends its output, which stops the reader.
	windows.ClosePseudoConsole(console)
	select {
	case <-readDone:
	case <-time.After(10 * time.Second):
	}
	in.Close()

	mu.Lock()
	err = os.WriteFile(screenPath, screen, 0o600)
	mu.Unlock()
	if err != nil {
		return 0, err
	}
	switch {
	case timedOut:
		return 0, fmt.Errorf("the command ran longer than %s: %w", timeout, exitError(124))
	case len(pending) > 0:
		return 0, fmt.Errorf("never prompted for %s: %w", pending[0][0], exitError(124))
	}
	return int(code), nil
}

// start runs the command line attached to the pseudo console.
func start(console windows.Handle, line, dir string) (*windows.ProcessInformation, error) {
	attrs, err := windows.NewProcThreadAttributeList(1)
	if err != nil {
		return nil, err
	}
	defer attrs.Delete()
	// The attribute's value is the console handle itself, not a pointer to it, so it is passed
	// as a plain integer rather than through attrs.Update, which keeps values as Go pointers.
	r, _, e := procUpdateProcThreadAttribute.Call(uintptr(unsafe.Pointer(attrs.List())), 0,
		windows.PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE, uintptr(console), unsafe.Sizeof(console), 0, 0)
	if r == 0 {
		return nil, fmt.Errorf("UpdateProcThreadAttribute: %w", e)
	}

	si := windows.StartupInfoEx{ProcThreadAttributeList: attrs.List()}
	si.Cb = uint32(unsafe.Sizeof(si))
	// Without this the child inherits this process's standard handles when they are redirected
	// (run-binary.py captures them), writes there instead of the pseudo console, and the prompt
	// never shows up on it. Invalid handles make it use the pseudo console's.
	si.Flags = windows.STARTF_USESTDHANDLES
	si.StdInput = windows.InvalidHandle
	si.StdOutput = windows.InvalidHandle
	si.StdErr = windows.InvalidHandle
	cmdline, err := syscall.UTF16PtrFromString(line)
	if err != nil {
		return nil, err
	}
	var cwd *uint16
	if dir != "" {
		if cwd, err = syscall.UTF16PtrFromString(dir); err != nil {
			return nil, err
		}
	}
	var pi windows.ProcessInformation
	if err := windows.CreateProcess(nil, cmdline, nil, nil, false,
		windows.EXTENDED_STARTUPINFO_PRESENT|windows.CREATE_UNICODE_ENVIRONMENT, nil, cwd, &si.StartupInfo, &pi); err != nil {
		return nil, fmt.Errorf("CreateProcess: %w", err)
	}
	return &pi, nil
}

// cmdLine builds `cmd.exe /d /s /c ""<arg>" "<arg>" ... > "<stdout>""`. With /s, cmd.exe strips
// the outer quotes and runs the rest as written. Every argument is quoted; one that holds a
// character cmd.exe or the quoting would treat specially is refused rather than escaped.
func cmdLine(command []string, stdoutPath string) (string, error) {
	var b strings.Builder
	b.WriteString(`cmd.exe /d /s /c "`)
	for _, a := range append(append([]string{}, command...), ">", stdoutPath) {
		if a == ">" {
			b.WriteString("> ")
			continue
		}
		if a == "" || strings.ContainsAny(a, "\"%!^&|<>\r\n") || strings.HasSuffix(a, `\`) {
			return "", fmt.Errorf("argument %q cannot be passed through cmd.exe", a)
		}
		b.WriteString(`"` + a + `" `)
	}
	b.WriteString(`"`)
	return b.String(), nil
}

// waitQuiet returns once no console output has arrived for quiet, or after max.
func waitQuiet(mu *sync.Mutex, screen *[]byte, quiet, max time.Duration) {
	end := time.Now().Add(max)
	mu.Lock()
	last := len(*screen)
	mu.Unlock()
	since := time.Now()
	for time.Now().Before(end) {
		time.Sleep(50 * time.Millisecond)
		mu.Lock()
		n := len(*screen)
		mu.Unlock()
		if n != last {
			last, since = n, time.Now()
			continue
		}
		if time.Since(since) >= quiet {
			return
		}
	}
}

func squeeze(s string) string {
	return strings.Map(func(r rune) rune {
		if r == ' ' || r == '\t' || r == '\r' || r == '\n' {
			return -1
		}
		return r
	}, s)
}
