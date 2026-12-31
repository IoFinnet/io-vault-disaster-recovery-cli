// Copyright (C) 2026 io finnet group, inc.
// SPDX-License-Identifier: AGPL-3.0-or-later
// Full license text available in LICENSE file in repository root.

package fileutils

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
)

// ErrExists is returned (wrapped) by WriteToNewFile when something already exists at the path:
// a file, a directory or a link, even one that points nowhere.
var ErrExists = errors.New("file already exists")

// errNoAtomicPublish is returned by publishNoReplace when the filesystem supports neither a
// no-replace rename nor hard links (FAT, exFAT, some network and FUSE filesystems).
var errNoAtomicPublish = errors.New("no atomic no-replace publish on this filesystem")

// writeHook, when set by a test, runs between writing the data and publishing the file, so a
// test can make the write fail or race there. publishHook replaces publishNoReplace.
var (
	writeHook   func(tmp *os.File) error
	publishHook func(tmp, final string) error
)

// partials are the temporary files being written right now, so RemovePartials can delete them
// if the process is told to stop halfway.
var partials sync.Map // path -> struct{}

// PartialSuffix ends the name of a file WriteToNewFile has not finished. Such a file may hold
// key material; one left behind (the process was killed while writing) is safe to delete.
const PartialSuffix = ".partial"

// WriteToNewFile writes data to a new file at filename, readable and writable by the owner only,
// for exports that hold key material. It never overwrites, follows or replaces anything already
// at filename, and leaves no partial file behind on an error:
//
//   - on Linux, where the filesystem allows, the data goes to an unnamed file in the same
//     directory (O_TMPFILE), flushed to disk, which is then linked as filename; that fails if
//     filename exists. If the process dies first, even by SIGKILL, the system discards the file;
//   - otherwise the data goes to dr-export-<random>.partial in the same directory, created
//     exclusively and owner-only from the start (on Windows with a protected DACL for the current
//     user and no sharing), then flushed to disk;
//   - it is then published under filename with an operation that fails if filename exists: a
//     no-replace rename (renameat2 on Linux, renamex_np on macOS, MoveFileEx on Windows), or else
//     a hard link;
//   - on a filesystem with neither (FAT, exFAT, some network and FUSE mounts) it falls back to
//     writing filename directly, created exclusively, and removes it again if writing fails;
//   - on any error the temporary file is removed and filename is left as it was. If the process
//     is stopped halfway by a signal it handles, RemovePartials deletes the temporary file; if it
//     is killed outright, a named temporary file stays behind.
//
// perm is the Unix mode for the new file; anything beyond owner read/write is refused.
func WriteToNewFile(filename string, data []byte, perm os.FileMode) error {
	if perm != PermissionOwnerRW {
		return fmt.Errorf("refusing mode %v for %s: exports are owner read/write only (0600)", perm, filepath.Base(filename))
	}
	if _, err := os.Lstat(filename); err == nil {
		return fmt.Errorf("%w: %s", ErrExists, filename)
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("cannot check %s: %w", filename, StripPathFromError(err))
	}

	dir := filepath.Dir(filename)
	if openUnnamedFn != nil && publishHook == nil {
		if done, err := writeUnnamed(dir, filename, data, perm); done {
			return err
		}
	}
	publish := publishNoReplace
	if publishHook != nil {
		publish = publishHook
	}
	// Find out first whether this filesystem can publish atomically, with an empty file, so the
	// key is never written to a temporary file that then has to be thrown away (on FAT and
	// network drives its freed blocks would keep a copy).
	if needProbe && !canPublish(dir, perm, publish) {
		return writeDirect(filename, data, perm)
	}
	tmp, tmpPath, err := createTemp(dir, perm)
	if err != nil {
		return fmt.Errorf("failed creating a file in %s: %w", dir, errnoOnly(err))
	}
	published := false
	var leftover error
	defer func() {
		if !published {
			_ = tmp.Close()
			if err := os.Remove(tmpPath); err != nil && !errors.Is(err, os.ErrNotExist) {
				leftover = err
			}
		}
		partials.Delete(tmpPath)
	}()
	fail := func(err error) error {
		// Removing the temporary file happens in the deferred function; say so if it fails.
		return &partialError{err: err, path: tmpPath, leftover: &leftover}
	}

	if err := writeAll(tmp, data); err != nil {
		return fail(fmt.Errorf("failed writing %s: %w", filepath.Base(filename), err))
	}
	if err := tmp.Close(); err != nil {
		return fail(fmt.Errorf("failed closing %s: %w", filepath.Base(filename), StripPathFromError(err)))
	}
	switch err := publish(tmpPath, filename); {
	case err == nil:
		published = true
		syncDir(dir)
		if _, statErr := os.Lstat(tmpPath); statErr == nil {
			// Published through a hard link, and the temporary name could not be removed.
			if rmErr := os.Remove(tmpPath); rmErr != nil {
				return fmt.Errorf("wrote %s, but could not remove the temporary file %s, which holds the same data: delete it", filename, filepath.Base(tmpPath))
			}
		}
		return nil
	case errors.Is(err, os.ErrExist):
		return fail(fmt.Errorf("%w: %s", ErrExists, filename))
	default:
		return fail(fmt.Errorf("failed creating %s: %w", filename, StripPathFromError(err)))
	}
}

// partialError adds to an error that the temporary file could not be removed, once the deferred
// removal has run.
type partialError struct {
	err      error
	path     string
	leftover *error
}

func (e *partialError) Error() string {
	if *e.leftover != nil {
		return fmt.Sprintf("%v (and the partial file %s could not be removed: delete it)", e.err, filepath.Base(e.path))
	}
	return e.err.Error()
}

func (e *partialError) Unwrap() error { return e.err }

// canPublish reports whether files can be published atomically in dir, by trying it with an
// empty probe file. Anything other than a clear "not supported here" counts as yes: the real
// publish then reports the problem.
func canPublish(dir string, perm os.FileMode, publish func(tmp, final string) error) bool {
	probe, probePath, err := createTemp(dir, perm)
	if err != nil {
		return true
	}
	_ = probe.Close()
	target := strings.TrimSuffix(probePath, PartialSuffix) + "-probe" + PartialSuffix
	if trackName(target) != nil {
		_ = os.Remove(probePath)
		partials.Delete(probePath)
		return true // the real write then reports ErrStopped
	}
	defer func() {
		_ = os.Remove(probePath)
		_ = os.Remove(target)
		partials.Delete(probePath)
		partials.Delete(target)
	}()
	err = publish(probePath, target)
	return !errors.Is(err, errNoAtomicPublish)
}

// writeAll writes, runs the test hook and flushes to disk.
func writeAll(f *os.File, data []byte) error {
	if _, err := f.Write(data); err != nil {
		return StripPathFromError(err)
	}
	if writeHook != nil {
		if err := writeHook(f); err != nil {
			return err
		}
	}
	if err := f.Sync(); err != nil {
		return StripPathFromError(err)
	}
	return nil
}

// writeDirect creates filename exclusively and writes data into it, removing it again if
// anything fails. Used only where the filesystem cannot publish a file atomically.
func writeDirect(filename string, data []byte, perm os.FileMode) error {
	f, err := openTracked(filename, perm)
	if err != nil {
		if errors.Is(err, ErrStopped) {
			return err
		}
		if errors.Is(err, os.ErrExist) {
			return fmt.Errorf("%w: %s", ErrExists, filename)
		}
		return fmt.Errorf("failed creating %s: %w", filename, errnoOnly(err))
	}
	defer partials.Delete(filename)
	cleanup := func(err error) error {
		if rmErr := os.Remove(filename); rmErr != nil && !errors.Is(rmErr, os.ErrNotExist) {
			return fmt.Errorf("%w (and the partial file %s could not be removed: delete it)", err, filename)
		}
		return err
	}
	if err := writeAll(f, data); err != nil {
		_ = f.Close()
		return cleanup(fmt.Errorf("failed writing %s: %w", filepath.Base(filename), err))
	}
	if err := f.Close(); err != nil {
		return cleanup(fmt.Errorf("failed closing %s: %w", filepath.Base(filename), StripPathFromError(err)))
	}
	syncDir(filepath.Dir(filename))
	return nil
}

// RemovePartials deletes the files WriteToNewFile is writing right now. Call it before the
// process exits on a signal, which skips deferred functions.
func RemovePartials() {
	partialsMu.Lock()
	defer partialsMu.Unlock()
	stopped = true
	partials.Range(func(k, _ any) bool {
		_ = os.Remove(k.(string))
		return true
	})
}

var (
	partialsMu sync.Mutex
	stopped    bool
	// openHook runs while a file is being created; tests use it.
	openHook func()
)

// ErrStopped is returned for a write that would start after RemovePartials: the process is
// ending on a signal.
var ErrStopped = errors.New("not writing: the program is stopping")

// openTracked creates path owner-only and registers it for RemovePartials, both under partialsMu,
// or refuses once RemovePartials has run. RemovePartials takes the same lock, so a file is either
// created before it (and removed by it) or not at all.
func openTracked(path string, perm os.FileMode) (*os.File, error) {
	partialsMu.Lock()
	defer partialsMu.Unlock()
	if stopped {
		return nil, ErrStopped
	}
	if openHook != nil {
		openHook()
	}
	f, err := openOwnerOnly(path, perm)
	if err != nil {
		return nil, err
	}
	partials.Store(path, struct{}{})
	return f, nil
}

// trackName registers a path that publish may create (the probe's target) for RemovePartials,
// or refuses once RemovePartials has run.
func trackName(path string) error {
	partialsMu.Lock()
	defer partialsMu.Unlock()
	if stopped {
		return ErrStopped
	}
	partials.Store(path, struct{}{})
	return nil
}

// errnoOnly drops the path from a path error: the caller names the file the user asked for.
func errnoOnly(err error) error {
	var pe *os.PathError
	if errors.As(err, &pe) {
		return pe.Err
	}
	return StripPathFromError(err)
}

// createTemp creates an owner-only file with a random name in dir. The name is short, so a long
// target name does not make it too long, and visible, so one left by a killed process is seen.
func createTemp(dir string, perm os.FileMode) (*os.File, string, error) {
	for i := 0; i < 16; i++ {
		var b [8]byte
		if _, err := rand.Read(b[:]); err != nil {
			return nil, "", err
		}
		p := filepath.Join(dir, "dr-export-"+hex.EncodeToString(b[:])+PartialSuffix)
		f, err := openTracked(p, perm)
		if err != nil {
			if errors.Is(err, os.ErrExist) {
				continue
			}
			return nil, "", err
		}
		return f, p, nil
	}
	return nil, "", errors.New("could not pick a temporary file name")
}
