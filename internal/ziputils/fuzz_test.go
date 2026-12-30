// Copyright (C) 2021 io finnet group, inc.
// SPDX-License-Identifier: AGPL-3.0-or-later
// Full license text available in LICENSE file in repository root.

package ziputils

import (
	"archive/zip"
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// FuzzZipDiscovery feeds arbitrary bytes as an input archive through bundle detection, the
// bundle listing and flat extraction. Invariants: no panic, and every extracted file lands in
// one new directory, with only .json and .dr files in it.
func FuzzZipDiscovery(f *testing.F) {
	seed := func(entries ...string) []byte {
		var buf bytes.Buffer
		w := zip.NewWriter(&buf)
		for i := 0; i+1 < len(entries); i += 2 {
			fw, err := w.Create(entries[i])
			if err != nil {
				f.Fatal(err)
			}
			if _, err := fw.Write([]byte(entries[i+1])); err != nil {
				f.Fatal(err)
			}
		}
		if err := w.Close(); err != nil {
			f.Fatal(err)
		}
		return buf.Bytes()
	}
	f.Add(seed("a.json", `{"vaults":{}}`, "b/c.dr", `{}`))
	f.Add(seed("a/x.json", `{}`, "b/x.json", `{}`))
	f.Add(seed("a/x.json", `{}`, "b/X.JSON", `{"a":1}`))
	f.Add(seed("manifest.json", `{}`, "dr/v.dr", `{}`))
	f.Add(seed("../x.json", `{}`, "__MACOSX/._x.json", "junk"))
	f.Add(seed("inner.zip", "PK"))
	f.Add(seed("x.json", ""))
	f.Add(seed("x.json", strings.Repeat(" ", 1<<16)))

	f.Fuzz(func(t *testing.T, raw []byte) {
		root := t.TempDir()
		zipPath := filepath.Join(root, "input.zip")
		if err := os.WriteFile(zipPath, raw, 0o600); err != nil {
			t.Fatal(err)
		}
		_ = IsBundleZip(zipPath)
		if names, err := BundleDREntries(zipPath); err == nil {
			for _, n := range names {
				if _, err := CheckEntryPath(n); err != nil {
					t.Fatalf("listed unsafe entry %q", n)
				}
			}
		}
		files, err := ProcessZipFile(zipPath)
		if err != nil {
			if len(files) != 0 {
				t.Fatal("files returned alongside an error")
			}
			return
		}
		dir := filepath.Dir(files[0])
		defer os.RemoveAll(dir)
		for _, file := range files {
			if filepath.Dir(file) != dir {
				t.Fatalf("extracted %q outside %q", file, dir)
			}
			if !allowedZipExtensions[strings.ToLower(filepath.Ext(file))] {
				t.Fatalf("extracted unsupported file %q", file)
			}
		}
	})
}
