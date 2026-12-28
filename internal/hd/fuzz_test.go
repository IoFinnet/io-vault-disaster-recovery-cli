// Copyright (C) 2021 io finnet group, inc.
// SPDX-License-Identifier: AGPL-3.0-or-later
// Full license text available in LICENSE file in repository root.

package hd

import (
	"bytes"
	"testing"

	"github.com/IoFinnet/io-vault-disaster-recovery-cli/internal/limits"
)

// FuzzParseCSV feeds arbitrary bytes as an HD addresses CSV and parses every derivation path it
// names. Invariants: no panic, at most limits.MaxCSVRows records, and every record's path that
// parses stays within the depth limit and out of the hardened range.
func FuzzParseCSV(f *testing.F) {
	f.Add([]byte("address,xpub,path,algorithm,curve,flags\naddr,xpub,m/44/0/0,ECDSA,secp256k1,0\n"))
	f.Add([]byte("address,xpub,path,algorithm,curve,flags\na,x,m/1',EDDSA,ed25519,\n"))
	f.Add([]byte("Flags,Curve,Algorithm,Path,XPub,Address\n1,ed25519,EDDSA,m,,a\n"))
	f.Add([]byte("address,xpub,path,algorithm,curve,flags\n\"a\n"))
	f.Add([]byte("address\n"))

	f.Fuzz(func(t *testing.T, raw []byte) {
		records, err := ParseCSVReader(bytes.NewReader(raw))
		if err != nil {
			return
		}
		if len(records) > limits.MaxCSVRows {
			t.Fatalf("%d records over the row limit", len(records))
		}
		for _, rec := range records {
			indexes, err := ParseDerivationPath(rec.Path)
			if err != nil {
				continue
			}
			if len(indexes) > limits.MaxDerivationPathDepth {
				t.Fatalf("path %q has %d indexes", rec.Path, len(indexes))
			}
			for _, i := range indexes {
				if i >= 0x80000000 {
					t.Fatalf("path %q has hardened index %d", rec.Path, i)
				}
			}
		}
	})
}
