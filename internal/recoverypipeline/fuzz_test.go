// Copyright (C) 2021 io finnet group, inc.
// SPDX-License-Identifier: AGPL-3.0-or-later
// Full license text available in LICENSE file in repository root.

package recoverypipeline

import (
	"archive/zip"
	"bytes"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/iofinnet/tss-lib/v3/crypto"
	"github.com/iofinnet/tss-lib/v3/crypto/vss"
	"github.com/iofinnet/tss-lib/v3/tss"
	ecdsa_keygen "github.com/iofinnet/tss-lib/v3/tss/ecdsa/keygen"
	eddsa_keygen "github.com/iofinnet/tss-lib/v3/tss/schnorr/keygen"
)

// Fuzz targets for the recovery pipeline's parsers and for its share and reshare selection.
// Invariants: no panic, bounded work, and an input that is not usable ends in an error, never
// in a recovered key that its shares do not support.

// FuzzSavedData feeds arbitrary bytes as a mnemonic-encrypted JSON backup (legacy flat-nonce
// or mobile v4/v5 shape), as Prepare reads it before decrypting.
func FuzzSavedData(f *testing.F) {
	cv := `{"ciphertext":"AA==","cipherparams":{"iv":"000000000000000000000000","tag":"00000000000000000000000000000000"},"cipher":"aes-256-gcm","hash":"00"}`
	f.Add([]byte(`{"vaults":{"v":{"2":` + cv + `,"3":` + cv + `}}}`))
	f.Add([]byte(`{"vaults":{"v":{"currentRequestId":"r","requests":{"r":` + cv + `}}}}`))
	f.Add([]byte(`{"vaults":{"v":{"currentRequestId":"x","requests":{}}}}`))
	f.Add([]byte(`{"vaults":{"v":{"-1":{}}}}`))
	f.Add([]byte(`{"vaults":{"v":{"99999999999999999999":{}}}}`))

	f.Fuzz(func(t *testing.T, raw []byte) {
		path := filepath.Join(t.TempDir(), "backup.json")
		if err := os.WriteFile(path, raw, 0o600); err != nil {
			t.Fatal(err)
		}
		saved, err := readSavedData(Artifact{Path: path, SourceID: path}, ErrorPresentation{})
		if err != nil {
			return
		}
		for _, override := range []bool{false, true} {
			targets := newestLegacyNonces(map[int]*SavedData{0: saved}, "", 2, override)
			for vID, entry := range saved.Vaults {
				if !entry.IsLegacy {
					if _, ok := entry.Requests[entry.CurrentRequestID]; !ok {
						t.Fatalf("v4 entry %q accepted with an unknown current request", vID)
					}
					continue
				}
				newest := newestLegacyNonce(entry.LegacyByNonce, 2, override)
				if newest > -1 {
					if _, ok := entry.LegacyByNonce[newest]; !ok || newest > targets[vID] {
						t.Fatalf("vault %q: nonce %d picked, target %d", vID, newest, targets[vID])
					}
				}
			}
		}
	})
}

// FuzzLegacyVault feeds arbitrary bytes as the decrypted payload of a legacy vault entry and
// inflates its shares, compressed ("V2") or plain, for both curves.
func FuzzLegacyVault(f *testing.F) {
	plain := `{"Xi":1,"ShareID":2,"ECDSAPub":{"Curve":"secp256k1","Coords":[` +
		`55066263022277343669578718895168534326250603453777594175500187360389116729240,` +
		`32670510020758816978083085130507043184471273380659243275938904335757337482424]}}`
	f.Add([]byte(`{"name":"n","threshold":2,"shares":[` + jsonString(plain) + `]}`))
	f.Add([]byte(`{"name":"n","curves":[{"algorithm":"ECDSA","shares":[` + jsonString(plain) + `]},{"algorithm":"EDDSA","shares":["{}"]}]}`))
	f.Add([]byte(`{"shares":["_V2_2_` + base64.StdEncoding.EncodeToString([]byte{1, 2, 3}) + `"]}`))
	f.Add([]byte(`{"shares":["_V2_nounderscore"]}`))

	f.Fuzz(func(t *testing.T, raw []byte) {
		var vault ClearVault
		if err := json.Unmarshal(raw, &vault); err != nil {
			return
		}
		shares := vault.SharesLegacy
		for _, c := range vault.Curves {
			shares = append(shares, c.Shares...)
		}
		if len(shares) > 64 {
			shares = shares[:64]
		}
		ec, err := inflateSharesForCurve[ecdsa_keygen.LocalPartySaveData](shares, true)
		if err == nil {
			for _, s := range ec {
				if s == nil {
					t.Fatal("nil share without an error")
				}
			}
			_, _, _, _ = dedupShares(ec, nil, nil)
			_ = checkSharePublicKeys(ec, ecdsaPub, tss.S256(), "ECDSA", nil)
		}
		if ed, err := inflateSharesForCurve[eddsa_keygen.LocalPartySaveData](shares, true); err == nil {
			_, _, _, _ = dedupShares(nil, ed, nil)
			_ = checkSharePublicKeys(ed, eddsaPub, tss.Edwards(), "EdDSA", nil)
		}
	})
}

func jsonString(s string) string {
	raw, _ := json.Marshal(s)
	return string(raw)
}

// FuzzBundleManifest feeds arbitrary bytes as a bundle's manifest.json.
func FuzzBundleManifest(f *testing.F) {
	for v := 1; v <= 5; v++ {
		f.Add(manifestJSON(v, ""))
	}
	f.Add([]byte(`{"formatVersion":3,"vaults":[{"vaultId":"v","files":[{"path":"../x.dr","bytes":-1,"problems":["file-too-large"]}]}]}`))
	f.Add([]byte(`{"formatVersion":"2"}`))

	f.Fuzz(func(t *testing.T, raw []byte) {
		m, err := parseBundleManifest(raw)
		if err != nil {
			if m != nil {
				t.Fatal("manifest returned alongside an error")
			}
			return
		}
		_ = integrityWarnings(m, "bundle.zip")
		_, _, _ = indexManifest(m, "bundle.zip")
		_ = warnDeclaredAbsent(m, map[string]string{}, "bundle.zip")
	})
}

// zipBytes builds an archive in memory for seeds.
func zipBytes(tb testing.TB, entries map[string]string) []byte {
	tb.Helper()
	var buf bytes.Buffer
	w := zip.NewWriter(&buf)
	for name, data := range entries {
		fw, err := w.Create(name)
		if err != nil {
			tb.Fatal(err)
		}
		if _, err := fw.Write([]byte(data)); err != nil {
			tb.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		tb.Fatal(err)
	}
	return buf.Bytes()
}

// FuzzExpandBundle feeds arbitrary bytes as a Virtual Signer bundle and extracts it. Nothing may
// be written outside the extraction directory.
func FuzzExpandBundle(f *testing.F) {
	f.Add(zipBytes(f, map[string]string{"manifest.json": string(manifestJSON(2, "")), "dr/v/s/r.ecdsa.secp256k1.dr": `{}`}))
	f.Add(zipBytes(f, map[string]string{"manifest.json": "{", "../x.dr": "{}", "nested.zip": "PK"}))
	f.Add(zipBytes(f, map[string]string{"a.dr": strings.Repeat("a", 1<<16)}))
	f.Add([]byte("PK\x05\x06" + strings.Repeat("\x00", 18)))

	f.Fuzz(func(t *testing.T, raw []byte) {
		root := t.TempDir()
		zipPath := filepath.Join(root, "bundle.zip")
		if err := os.WriteFile(zipPath, raw, 0o600); err != nil {
			t.Fatal(err)
		}
		out := filepath.Join(root, "out")
		if err := os.Mkdir(out, 0o700); err != nil {
			t.Fatal(err)
		}
		artifacts, _, _, err := expandBundle(zipPath, out, ErrorPresentation{})
		if err != nil {
			return
		}
		for _, a := range artifacts {
			if rel, err := filepath.Rel(out, a.Path); err != nil || strings.HasPrefix(rel, "..") {
				t.Fatalf("artifact %q outside the extraction directory", a.Path)
			}
		}
		entries, err := os.ReadDir(root)
		if err != nil {
			t.Fatal(err)
		}
		if len(entries) != 2 {
			t.Fatalf("extraction wrote outside its directory: %v", entries)
		}
	})
}

// fuzzChainNode is one reshare of a fuzzed chain.
type fuzzChainNode struct {
	ID        string `json:"id"`
	Prev      string `json:"prev"`
	Threshold int    `json:"t"`
	ECDSA     int    `json:"ec"`
	EdDSA     int    `json:"ed"`
	HasEdDSA  bool   `json:"hasEd"`
}

// FuzzReshareSelection builds a vault's .dr reshare chain and JSON-path contribution from the
// input and runs the selection. The pick must be a reshare in the chain that has quorum, unless
// it was forced by the override; listing always names a reshare of a non-empty chain.
func FuzzReshareSelection(f *testing.F) {
	f.Add([]byte(`[{"id":"a","t":2,"ec":2},{"id":"b","prev":"a","t":2,"ec":1}]`), "", "", "", uint8(0))
	f.Add([]byte(`[{"id":"a","prev":"b","t":2,"ec":2},{"id":"b","prev":"a","t":2,"ec":2}]`), "", "a", "", uint8(1))
	f.Add([]byte(`[{"id":"a","t":2,"ec":2},{"id":"c","t":2,"ec":2}]`), "", "", "c", uint8(2))
	f.Add([]byte(`[{"id":"a","t":0,"ec":0,"hasEd":true}]`), "a", "", "a", uint8(3))

	f.Fuzz(func(t *testing.T, raw []byte, override, hint, jsonRequestID string, jsonShares uint8) {
		var nodes []fuzzChainNode
		if json.Unmarshal(raw, &nodes) != nil || len(nodes) > 64 {
			return
		}
		chain := make(drReshareChain)
		for _, n := range nodes {
			entry := &drVaultShares{threshold: n.Threshold, previousRequestId: n.Prev, hasEdDSA: n.HasEdDSA}
			for i := 0; i < min(max(n.ECDSA, 0), 64); i++ {
				s := &ecdsa_keygen.LocalPartySaveData{}
				s.ShareID, s.Xi = big.NewInt(int64(i+1)), big.NewInt(1)
				entry.ecdsa = append(entry.ecdsa, s)
			}
			for i := 0; i < min(max(n.EdDSA, 0), 64); i++ {
				s := &eddsa_keygen.LocalPartySaveData{}
				s.ShareID, s.Xi = big.NewInt(int64(i+1)), big.NewInt(1)
				entry.eddsa = append(entry.eddsa, s)
			}
			chain[n.ID] = entry
		}
		jsonPart := jsonContribution{RequestID: jsonRequestID, ECDSA: int(jsonShares % 8), EdDSA: int(jsonShares / 32)}

		picked, _, err := chain.pick(override, hint, jsonPart)
		if err == nil && picked != "" {
			entry, ok := chain[picked]
			if !ok {
				t.Fatalf("picked %q, not in the chain", picked)
			}
			if picked != override {
				extra, _ := jsonExtras(picked, entry, jsonPart)
				if !hasQuorum(entry, extra.ECDSA, extra.EdDSA) {
					t.Fatalf("picked %q without quorum", picked)
				}
			}
		}
		listed := chain.pickForListing()
		if _, ok := chain[listed]; len(chain) > 0 && !ok {
			t.Fatalf("listing picked %q, not in the chain", listed)
		}
		ordered, _ := chainHead(chain)
		if len(ordered) > len(chain) {
			t.Fatalf("chain walk visited %d reshares of %d", len(ordered), len(chain))
		}
	})
}

// fuzzShare is one share of a fuzzed pool: decimal share ID and secret, either may be absent.
type fuzzShare struct {
	ID string `json:"id"`
	Xi string `json:"xi"`
}

// FuzzShareValidation runs a fuzzed share pool through the checks Prepare applies and then
// through reconstruction, the step the checks protect: whatever passes them must reconstruct
// without panicking, and the result counts only when every share's public key matches it.
func FuzzShareValidation(f *testing.F) {
	n := tss.S256().Params().N
	f.Add([]byte(`[{"id":"1","xi":"5"},{"id":"2","xi":"7"}]`), uint8(2))
	f.Add([]byte(`[{"id":"1","xi":"5"},{"id":"1","xi":"5"}]`), uint8(2))
	f.Add([]byte(`[{"id":"1","xi":"5"},{"id":"`+new(big.Int).Add(n, big.NewInt(1)).String()+`","xi":"5"}]`), uint8(2))
	f.Add([]byte(`[{"id":"0","xi":"5"},{"id":"","xi":"5"},{"id":"-3","xi":""}]`), uint8(1))
	f.Add([]byte(`[{"id":"`+n.String()+`","xi":"1"},{"id":"3","xi":"1"}]`), uint8(2))

	// Every fuzzed share carries the public key of a fixed secret.
	x, y := tss.S256().ScalarBaseMult(big.NewInt(42).Bytes())
	pub, err := crypto.NewECPoint(tss.S256(), x, y)
	if err != nil {
		f.Fatal(err)
	}

	f.Fuzz(func(t *testing.T, raw []byte, threshold uint8) {
		var pool []fuzzShare
		if json.Unmarshal(raw, &pool) != nil || len(pool) > 32 {
			return
		}
		shares := make([]*ecdsa_keygen.LocalPartySaveData, 0, len(pool))
		for _, p := range pool {
			s := &ecdsa_keygen.LocalPartySaveData{ECDSAPub: pub}
			s.ShareID, _ = new(big.Int).SetString(p.ID, 10)
			s.Xi, _ = new(big.Int).SetString(p.Xi, 10)
			shares = append(shares, s)
		}
		kept, _, _, err := dedupShares(shares, nil, nil)
		if err != nil || checkSharePublicKeys(kept, ecdsaPub, tss.S256(), "ECDSA", nil) != nil {
			return
		}
		tPlus1 := int(threshold%8) + 1
		if len(kept) < tPlus1 {
			return
		}
		vssShares := make(vss.Shares, len(kept))
		for i, s := range kept {
			vssShares[i] = &vss.Share{Threshold: tPlus1 - 1, ID: s.ShareID, Share: s.Xi}
		}
		secret, err := vssShares.ReConstruct(tss.S256())
		if err != nil {
			return
		}
		rx, ry := tss.S256().ScalarBaseMult(new(big.Int).Mod(secret, n).Bytes())
		recovered, err := crypto.NewECPoint(tss.S256(), rx, ry)
		if err != nil {
			return // the zero scalar has no public key: nothing is recovered
		}
		res := &Result{SharesECDSA: VaultAllSharesECDSA{"v": kept}}
		verifyErr := res.VerifyRecoveredKeys("v", recovered, nil)
		if verifyErr == nil && !recovered.Equals(pub) {
			t.Fatal("a key that does not match the shares passed verification")
		}
	})
}
