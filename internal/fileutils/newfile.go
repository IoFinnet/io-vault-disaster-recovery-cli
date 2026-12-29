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
)

// ErrExists is returned (wrapped) by WriteToNewFile when something already exists at the path:
// a file, a directory or a link, even one that points nowhere.
var ErrExists = errors.New("file already exists")

// writeHook, when set by a test, runs between writing the data and publishing the file, so a
// test can make the write fail there.
var writeHook func(tmp *os.File) error

// WriteToNewFile writes data to a new file at filename, readable and writable by the owner only,
// for exports that hold key material. It never overwrites, follows or replaces anything already
// at filename, and leaves no partial file behind:
//
//   - the data goes to a temporary file with a random name in the same directory, created
//     exclusively and owner-only (on Windows with a protected DACL for the current user alone),
//     then flushed to disk;
//   - the temporary file is then published under filename with an operation that fails if
//     filename exists (link on Unix, MoveFileEx without replace on Windows), so a file or link
//     created there in the meantime is not overwritten;
//   - on any error the temporary file is removed and filename is left as it was.
//
// perm is the Unix mode for the new file; anything beyond owner read/write is refused.
func WriteToNewFile(filename string, data []byte, perm os.FileMode) error {
	if perm&^PermissionOwnerRW != 0 {
		return fmt.Errorf("refusing mode %v for %s: exports are owner read/write only", perm, filepath.Base(filename))
	}
	if _, err := os.Lstat(filename); err == nil {
		return fmt.Errorf("%w: %s", ErrExists, filename)
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("cannot check %s: %w", filename, StripPathFromError(err))
	}

	dir := filepath.Dir(filename)
	tmp, tmpPath, err := createTemp(dir, filepath.Base(filename), perm)
	if err != nil {
		return fmt.Errorf("failed creating file in %s: %w", dir, StripPathFromError(err))
	}
	published := false
	defer func() {
		if !published {
			_ = tmp.Close()
			_ = os.Remove(tmpPath)
		}
	}()

	if _, err := tmp.Write(data); err != nil {
		return fmt.Errorf("failed writing %s: %w", filepath.Base(filename), StripPathFromError(err))
	}
	if writeHook != nil {
		if err := writeHook(tmp); err != nil {
			return fmt.Errorf("failed writing %s: %w", filepath.Base(filename), err)
		}
	}
	if err := tmp.Sync(); err != nil {
		return fmt.Errorf("failed flushing %s to disk: %w", filepath.Base(filename), StripPathFromError(err))
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("failed closing %s: %w", filepath.Base(filename), StripPathFromError(err))
	}
	if err := publishNoReplace(tmpPath, filename); err != nil {
		if errors.Is(err, os.ErrExist) {
			return fmt.Errorf("%w: %s", ErrExists, filename)
		}
		return fmt.Errorf("failed creating %s: %w", filename, StripPathFromError(err))
	}
	published = true
	syncDir(dir)
	return nil
}

// createTemp creates an owner-only file with a random name next to the target.
func createTemp(dir, base string, perm os.FileMode) (*os.File, string, error) {
	for i := 0; i < 16; i++ {
		var b [8]byte
		if _, err := rand.Read(b[:]); err != nil {
			return nil, "", err
		}
		p := filepath.Join(dir, "."+base+"."+hex.EncodeToString(b[:])+".tmp")
		f, err := openOwnerOnly(p, perm)
		if errors.Is(err, os.ErrExist) {
			continue
		}
		if err != nil {
			return nil, "", err
		}
		return f, p, nil
	}
	return nil, "", errors.New("could not pick a temporary file name")
}
