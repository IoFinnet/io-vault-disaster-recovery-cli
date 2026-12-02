// Copyright (C) 2021 io finnet group, inc.
// SPDX-License-Identifier: AGPL-3.0-or-later
// Full license text available in LICENSE file in repository root.

package pqrecovery

import (
	"bytes"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

func preflightExportSecurity(path string) error {
	dir := filepath.Dir(path)
	if err := ensurePrivateDir(dir); err != nil {
		return err
	}
	for _, target := range []string{path, path + ".txhash"} {
		if _, err := os.Lstat(target); err == nil {
			if err := validatePrivateFile(target, "export target"); err != nil {
				return err
			}
		} else if !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	// Probe file creation as well as directory ACLs. This catches filesystems
	// that expose directory security metadata but cannot enforce a protected
	// owner-only ACL on new files, before an authority reservation is consumed.
	probe, err := createPrivateTemp(dir, ".prawns-permission-check-*")
	if err != nil {
		return fmt.Errorf("verify private export file creation: %w", err)
	}
	probePath := probe.Name()
	if err := probe.Close(); err != nil {
		_ = os.Remove(probePath)
		return err
	}
	if err := os.Remove(probePath); err != nil {
		return err
	}
	return syncDirectory(dir)
}

func writeExact(path string, data []byte) error {
	if err := ensurePrivateDir(filepath.Dir(path)); err != nil {
		return err
	}
	_, err := os.Lstat(path)
	if err == nil {
		if err := validatePrivateFile(path, "export target"); err != nil {
			return err
		}
		existing, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		if !bytes.Equal(existing, data) {
			return fmt.Errorf("export target already exists with different content: %s", path)
		}
		return nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return atomicWrite(path, data, nil)
}

// exportSigned writes the exact raw type-0x06 envelope and a sibling lowercase
// transaction hash. Each file is atomic. A crash between them is repaired by an
// exact re-export from the already committed journal without calling the signer.
func exportSigned(path string, envelope []byte, hash [32]byte, faults FaultInjector) error {
	if err := writeExact(path, envelope); err != nil {
		return err
	}
	if err := hit(faults, FaultDuringExport); err != nil {
		return err
	}
	hashText := append([]byte("0x"), []byte(hex.EncodeToString(hash[:]))...)
	hashText = append(hashText, '\n')
	return writeExact(path+".txhash", hashText)
}
