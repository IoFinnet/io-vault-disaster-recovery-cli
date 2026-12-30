// Copyright (C) 2026 io finnet group, inc.
// SPDX-License-Identifier: AGPL-3.0-or-later
// Full license text available in LICENSE file in repository root.

// Package tempdir gives the recovery tool one private temporary directory per run. Every
// temporary directory the tool makes (extracted ZIP files, bundle contents, browser UI uploads)
// goes inside it, so one removal clears them all, and a run that crashed or was killed leaves a
// single directory that the next run recognises and removes.
//
// The directory is <os.TempDir()>/io-dr-<pid>-<random>: readable by the owner only (0700, and on
// Windows a protected DACL for the current user), named after the process that owns it, so a
// later run can tell whether that process is still running.
package tempdir

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Prefix starts the name of every session directory.
const Prefix = "io-dr-"

// legacyPrefixes name the temporary directories earlier versions made directly in the system
// temporary directory, with no owner process in the name.
var legacyPrefixes = []string{"vault-recovery-zip-", "vault-recovery-bundle-", "vault-recovery-web-"}

// legacyAge is how old such a directory must be before a run removes it: no run takes that long.
const legacyAge = 24 * time.Hour

var (
	mu sync.Mutex
	// roots maps each base directory used in this run to the session directory made in it.
	// A run uses one base; tests change TMPDIR between cases and get one directory per base.
	roots = map[string]string{}
	// closed is set by Cleanup: the run is ending, and no new directory may appear after it.
	closed bool
)

// ErrClosed is returned by Root and MkdirTemp after Cleanup.
var ErrClosed = errors.New("the run's temporary directory has been removed")

// base is the directory sessions are made in; tests point it elsewhere.
var base = os.TempDir

// Root returns this run's directory, creating it on first use.
func Root() (string, error) {
	mu.Lock()
	defer mu.Unlock()
	if closed {
		return "", ErrClosed
	}
	b := base()
	if r, ok := roots[b]; ok {
		return r, nil
	}
	var rnd [8]byte
	if _, err := rand.Read(rnd[:]); err != nil {
		return "", err
	}
	dir := filepath.Join(b, Prefix+strconv.Itoa(os.Getpid())+"-"+hex.EncodeToString(rnd[:]))
	if err := mkdirPrivate(dir); err != nil {
		return "", fmt.Errorf("cannot create the temporary directory: %w", err)
	}
	roots[b] = dir
	go keepFresh(dir)
	return dir, nil
}

// MkdirTemp creates a new directory inside this run's directory, as os.MkdirTemp does.
func MkdirTemp(pattern string) (string, error) {
	r, err := Root()
	if err != nil {
		return "", err
	}
	return os.MkdirTemp(r, pattern)
}

// Cleanup removes this run's directory and everything in it, and stops Root and MkdirTemp from
// making a new one. It is safe to call more than once, and when no directory was created.
func Cleanup() error {
	mu.Lock()
	defer mu.Unlock()
	closed = true
	var first error
	for b, r := range roots {
		if err := os.RemoveAll(r); err != nil {
			if first == nil {
				first = err
			}
			continue
		}
		delete(roots, b)
	}
	return first
}

// SweepStale removes what earlier runs left behind: session directories whose process is no
// longer running, and directories from earlier versions that are at least a day old. Only
// directories owned by the current user are touched. A session directory is also removed once it
// is a day old, whatever its process id says: the id may have been reused by another process. It
// returns the names it removed and the errors it met; neither stops the run.
func SweepStale() (removed []string, errs []error) {
	dir := base()
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, []error{err}
	}
	now := time.Now()
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		name := e.Name()
		path := filepath.Join(dir, name)
		stale := false
		switch {
		case strings.HasPrefix(name, Prefix):
			pid, ok := sessionPID(name)
			if !ok || pid == os.Getpid() {
				break
			}
			stale = !processRunning(pid)
			if info, err := e.Info(); !stale && err == nil {
				stale = now.Sub(info.ModTime()) >= legacyAge
			}
		case hasLegacyPrefix(name):
			if info, err := e.Info(); err == nil {
				stale = now.Sub(info.ModTime()) >= legacyAge
			}
		}
		if !stale || !ownedByMe(path) {
			continue
		}
		if err := os.RemoveAll(path); err != nil {
			errs = append(errs, err)
			continue
		}
		removed = append(removed, name)
	}
	return removed, errs
}

// keepFresh updates the directory's modification time every 10 minutes while the run lasts, so
// another run's SweepStale never takes a long-lived session (a browser UI left open) for a day-old
// one. It stops once the directory is gone, and never creates it.
func keepFresh(dir string) {
	for {
		time.Sleep(10 * time.Minute)
		now := time.Now()
		if err := os.Chtimes(dir, now, now); err != nil {
			return
		}
	}
}

// sessionPID reads the process id from a session directory's name.
func sessionPID(name string) (int, bool) {
	rest := strings.TrimPrefix(name, Prefix)
	pidText, _, found := strings.Cut(rest, "-")
	if !found {
		return 0, false
	}
	pid, err := strconv.Atoi(pidText)
	if err != nil || pid <= 0 {
		return 0, false
	}
	return pid, true
}

func hasLegacyPrefix(name string) bool {
	for _, p := range legacyPrefixes {
		if strings.HasPrefix(name, p) {
			return true
		}
	}
	return false
}
