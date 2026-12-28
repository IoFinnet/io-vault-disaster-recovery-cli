// Copyright (C) 2021 io finnet group, inc.
// SPDX-License-Identifier: AGPL-3.0-or-later
// Full license text available in LICENSE file in repository root.

// The constraint raises this file's language version for crypto/mlkem/mlkemtest (Go 1.26);
// the module itself still targets an older Go.

//go:build go1.26

// Command gen writes the input files of the known-answer set (testdata/kat/fixtures) and the
// list of cases that use them (testdata/kat/cases.json) from testdata/kat/spec.json.
//
// Everything is deterministic: secrets, share polynomials, share IDs, mnemonics, ML-KEM keys,
// encapsulation randomness and AES-GCM nonces all come from SHA-256 of public labels, so a
// second run writes the same bytes. The files are PUBLIC TEST DATA and never hold funds.
//
// It writes only the inputs. The expected outputs come from reference/kat_reference.py, an
// independent implementation that does not use this code base; this program does not read
// them. Run from the repository root:
//
//	go run ./testdata/kat/gen
package main

import (
	"archive/zip"
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/mlkem"
	"crypto/mlkem/mlkemtest"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/asn1"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"flag"
	"fmt"
	"log"
	"math/big"
	"os"
	"path/filepath"

	"github.com/iofinnet/tss-lib/v3/crypto"
	"github.com/iofinnet/tss-lib/v3/tss"
	"github.com/tyler-smith/go-bip39"
)

// --- spec ---------------------------------------------------------------------------------------

type secretRef struct {
	Label   string `json:"label"`
	Counter int    `json:"counter"`
}

type specVault struct {
	ID    string     `json:"id"`
	Name  string     `json:"name"`
	ECDSA secretRef  `json:"ecdsa"`
	EdDSA *secretRef `json:"eddsa"`
}

type specHD struct {
	ID    string `json:"id"`
	Vault string `json:"vault"`
	CSV   string `json:"csv"`
}

type spec struct {
	FormatVersion int         `json:"formatVersion"`
	Domain        string      `json:"domain"`
	Vaults        []specVault `json:"vaults"`
	// NegativeVaults are the vaults of negative cases whose shares do reconstruct a key (one
	// that must then be refused). The reference computes their keys so both runners can check
	// that no output contains them.
	NegativeVaults []specVault `json:"negativeVaults"`
	HD             []specHD    `json:"hd"`
}

// --- wire format, version 1 ---------------------------------------------------------------------
//
// The share payloads and the .dr envelope are written from these local definitions, not from
// the tool's internal/dr types, so the fixtures stay version 1 files whatever the tool's types
// become. A tool that moves to a new format must still read these files (or reject them with a
// clear error); regenerating them from its new types would hide exactly that change.

const (
	// wireFormatVersion is the .dr envelope's formatVersion these fixtures declare.
	wireFormatVersion = 1
	// wireKEMSuite is the envelope's kemSuite for version 1.
	wireKEMSuite = "ML-KEM-768+AES-256-GCM"
)

// wirePoint is a public key as {"Curve": "...", "Coords": [X, Y]}.
type wirePoint struct {
	Curve  string
	Coords [2]*big.Int
}

// wireECDSAShare and wireEdDSAShare are one signer's share in a payload. Field order is the
// JSON key order.
type wireECDSAShare struct {
	Xi, ShareID *big.Int
	ECDSAPub    *wirePoint
}

type wireEdDSAShare struct {
	Xi, ShareID *big.Int
	EDDSAPub    *wirePoint
}

// wireECDSAPayload and wireEdDSAPayload are the share payloads inside mobile exports and .dr
// files. Threshold is always written (0 in mobile payloads, which carry it outside).
type wireECDSAPayload struct {
	Data      []*wireECDSAShare
	VaultId   string
	Threshold int
}

type wireEdDSAPayload struct {
	Data      []*wireEdDSAShare
	VaultId   string
	Threshold int
}

// wireEnvelope is the .dr file's JSON envelope.
type wireEnvelope struct {
	FormatVersion     int    `json:"formatVersion,omitempty"`
	KEMSuite          string `json:"kemSuite,omitempty"`
	VaultId           string `json:"vaultId"`
	RequestId         string `json:"requestId"`
	PreviousRequestId string `json:"previousRequestId,omitempty"`
	Algo              string `json:"algo"`
	Curve             string `json:"curve"`
	DataB64           string `json:"dataB64"`
}

// --- deterministic randomness -------------------------------------------------------------------

var domain string

// labelBytes is SHA-256("<domain>/<label>/<counter>"), the rule reference/kat_reference.py uses
// for the secrets too.
func labelBytes(label string, counter int) []byte {
	sum := sha256.Sum256([]byte(fmt.Sprintf("%s/%s/%d", domain, label, counter)))
	return sum[:]
}

// stream returns n bytes for label: SHA-256 in counter mode.
func stream(label string, n int) []byte {
	out := make([]byte, 0, n+32)
	for i := 0; len(out) < n; i++ {
		out = append(out, labelBytes("stream/"+label, i)...)
	}
	return out[:n]
}

// scalar derives a nonzero scalar below order from label.
func scalar(label string, counter int, order *big.Int) *big.Int {
	k := new(big.Int).SetBytes(labelBytes(label, counter))
	k.Mod(k, order)
	if k.Sign() == 0 {
		log.Fatalf("%s/%d: zero scalar", label, counter)
	}
	return k
}

// randomScalar derives a nonzero scalar below order from a stream label.
func randomScalar(label string, order *big.Int) *big.Int {
	for i := 0; ; i++ {
		k := new(big.Int).SetBytes(stream(fmt.Sprintf("%s/%d", label, i), 32))
		k.Mod(k, order)
		if k.Sign() != 0 {
			return k
		}
	}
}

// --- secret sharing -----------------------------------------------------------------------------

type curveKind int

const (
	secp curveKind = iota
	edwards
)

func order(c curveKind) *big.Int {
	if c == secp {
		return tss.S256().Params().N
	}
	return tss.Edwards().Params().N
}

func pubPoint(c curveKind, k *big.Int) *wirePoint {
	ec, name := tss.S256(), "secp256k1"
	if c == edwards {
		ec, name = tss.Edwards(), "ed25519"
	}
	p, err := crypto.ScalarBaseMult(ec, k)
	if err != nil {
		log.Fatal(err)
	}
	return &wirePoint{Curve: name, Coords: [2]*big.Int{p.X(), p.Y()}}
}

// share is one signer's Shamir share of a round.
type share struct {
	ID, Xi *big.Int
}

// round is one keygen or reshare of a key: the same secret, a fresh polynomial and fresh IDs.
type round struct {
	RequestID string
	Threshold int // shares needed (the vault quorum)
	ECDSA     []share
	EdDSA     []share // nil when the vault has no EdDSA key
	ECDSAPub  *wirePoint
	EdDSAPub  *wirePoint
}

// split shares secret into n shares, any threshold of which reconstruct it, with share IDs and
// coefficients drawn from label.
func split(label string, c curveKind, secret *big.Int, threshold, n int) []share {
	q := order(c)
	coeffs := []*big.Int{secret}
	for i := 1; i < threshold; i++ {
		coeffs = append(coeffs, randomScalar(fmt.Sprintf("%s/coefficient/%d", label, i), q))
	}
	shares := make([]share, n)
	seen := map[string]bool{}
	for i := range shares {
		id := randomScalar(fmt.Sprintf("%s/share-id/%d", label, i), q)
		if seen[id.String()] {
			log.Fatalf("%s: repeated share id", label)
		}
		seen[id.String()] = true
		xi := new(big.Int)
		for j := len(coeffs) - 1; j >= 0; j-- { // Horner
			xi.Mul(xi, id)
			xi.Add(xi, coeffs[j])
			xi.Mod(xi, q)
		}
		shares[i] = share{ID: id, Xi: xi}
	}
	return shares
}

type vaultKeys struct {
	ID, Name     string
	ECDSA, EdDSA *big.Int // EdDSA nil when absent
}

func newRound(v vaultKeys, requestID string, threshold, n int) round {
	r := round{RequestID: requestID, Threshold: threshold}
	r.ECDSA = split(v.ID+"/"+requestID+"/ecdsa", secp, v.ECDSA, threshold, n)
	r.ECDSAPub = pubPoint(secp, v.ECDSA)
	if v.EdDSA != nil {
		r.EdDSA = split(v.ID+"/"+requestID+"/eddsa", edwards, v.EdDSA, threshold, n)
		r.EdDSAPub = pubPoint(edwards, v.EdDSA)
	}
	return r
}

func (r round) ecdsaPayload(vaultID string, i int, withThreshold bool) *wireECDSAPayload {
	p := &wireECDSAPayload{
		Data:    []*wireECDSAShare{{Xi: r.ECDSA[i].Xi, ShareID: r.ECDSA[i].ID, ECDSAPub: r.ECDSAPub}},
		VaultId: vaultID,
	}
	if withThreshold {
		p.Threshold = r.Threshold
	}
	return p
}

func (r round) eddsaPayload(vaultID string, i int, withThreshold bool) *wireEdDSAPayload {
	p := &wireEdDSAPayload{
		Data:    []*wireEdDSAShare{{Xi: r.EdDSA[i].Xi, ShareID: r.EdDSA[i].ID, EDDSAPub: r.EdDSAPub}},
		VaultId: vaultID,
	}
	if withThreshold {
		p.Threshold = r.Threshold
	}
	return p
}

// --- file formats -------------------------------------------------------------------------------

var outDir string

func mustJSON(v any) []byte {
	b, err := json.Marshal(v)
	if err != nil {
		log.Fatal(err)
	}
	return b
}

func writeFile(rel string, data []byte) string {
	path := filepath.Join(outDir, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		log.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0o644); err != nil {
		log.Fatal(err)
	}
	return rel
}

// mnemonic is a 24-word phrase from label's entropy.
func mnemonic(label string) string {
	m, err := bip39.NewMnemonic(stream("mnemonic/"+label, 32))
	if err != nil {
		log.Fatal(err)
	}
	return m
}

// sealGCM encrypts plaintext with the phrase's entropy as the AES-256 key, as the mobile app
// and the legacy exports do, and returns the vault entry. hexParams writes iv/tag as hex (the
// legacy encoding) instead of base64 (current exports).
func sealGCM(phrase, label string, plaintext []byte, hexParams bool) map[string]any {
	key, err := bip39.EntropyFromMnemonic(phrase)
	if err != nil {
		log.Fatal(err)
	}
	blk, err := aes.NewCipher(key)
	if err != nil {
		log.Fatal(err)
	}
	gcm, err := cipher.NewGCM(blk)
	if err != nil {
		log.Fatal(err)
	}
	nonce := stream("gcm-nonce/"+label, gcm.NonceSize())
	sealed := gcm.Seal(nil, nonce, plaintext, nil)
	ct, tag := sealed[:len(sealed)-gcm.Overhead()], sealed[len(sealed)-gcm.Overhead():]
	hash := sha512.Sum512(plaintext)
	enc := base64.StdEncoding.EncodeToString
	if hexParams {
		enc = hex.EncodeToString
	}
	return map[string]any{
		"ciphertext":   base64.StdEncoding.EncodeToString(ct),
		"cipherparams": map[string]any{"iv": enc(nonce), "tag": enc(tag)},
		"cipher":       "aes-256-gcm",
		"hash":         hex.EncodeToString(hash[:]),
	}
}

// mobileRequest is signer i's share of one round, in a mobile export.
type mobileRequest struct {
	Round round
	V4    bool // the v4 payload: a bare share array without the threshold
}

// mobileFile writes a mobile app export (v4 or v5 payloads) for one signer and one vault.
func mobileFile(rel, phrase, vaultID string, signer int, current string, requests []mobileRequest) string {
	reqs := map[string]any{}
	for _, mr := range requests {
		r := mr.Round
		shares := []map[string]any{{
			"algorithm": "ECDSA", "curve": "Secp256k1",
			"data": base64.StdEncoding.EncodeToString(mustJSON(r.ecdsaPayload(vaultID, signer, false))),
		}}
		if r.EdDSA != nil {
			shares = append(shares, map[string]any{
				"algorithm": "EDDSA", "curve": "Edwards",
				"data": base64.StdEncoding.EncodeToString(mustJSON(r.eddsaPayload(vaultID, signer, false))),
			})
		}
		var payload any = map[string]any{"threshold": r.Threshold, "shares": shares}
		if mr.V4 {
			payload = shares
		}
		reqs[r.RequestID] = sealGCM(phrase, rel+"/"+r.RequestID, mustJSON(payload), false)
	}
	doc := map[string]any{"vaults": map[string]any{vaultID: map[string]any{"currentRequestId": current, "requests": reqs}}}
	return writeFile(rel, mustJSON(doc))
}

// legacyVault is one vault's reshares in a legacy (flat reshare nonce) export.
type legacyVault struct {
	ID, Name string
	ByNonce  map[int]round
	// OldShape writes the ECDSA shares in the top-level "shares" field of vaults made before
	// EdDSA, instead of "curves".
	OldShape bool
}

// legacyFile writes a legacy mnemonic-encrypted export for one signer.
func legacyFile(rel, phrase string, signer int, vaults []legacyVault) string {
	all := map[string]any{}
	for _, v := range vaults {
		byNonce := map[string]any{}
		for nonce, r := range v.ByNonce {
			ecdsaShare := string(mustJSON(r.ecdsaPayload(v.ID, signer, false).Data[0]))
			clear := map[string]any{"name": v.Name, "threshold": r.Threshold}
			if v.OldShape {
				clear["shares"] = []string{ecdsaShare}
			} else {
				curves := []map[string]any{{"algorithm": "ECDSA", "shares": []string{ecdsaShare}}}
				if r.EdDSA != nil {
					edShare := string(mustJSON(r.eddsaPayload(v.ID, signer, false).Data[0]))
					curves = append(curves, map[string]any{"algorithm": "EDDSA", "shares": []string{edShare}})
				}
				clear["curves"] = curves
			}
			byNonce[fmt.Sprint(nonce)] = sealGCM(phrase, fmt.Sprintf("%s/%s/%d", rel, v.ID, nonce), mustJSON(clear), true)
		}
		all[v.ID] = byNonce
	}
	return writeFile(rel, mustJSON(map[string]any{"vaults": all}))
}

// --- Virtual Signer files -----------------------------------------------------------------------

var oidMLKEM768 = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 4, 2}

type mlkemKey struct {
	Rel string
	Key *mlkem.DecapsulationKey768
}

// pemPreamble is the first line of every key file: these keys are public test data.
const pemPreamble = "PUBLIC TEST KEY - synthetic, derived from a public label in spec.json, never use for real data\n"

// mlkemKeyFile writes an ML-KEM-768 private key PEM (PKCS#8 around the 64-byte seed).
func mlkemKeyFile(name string) mlkemKey {
	seed := stream("mlkem-seed/"+name, 64)
	key, err := mlkem.NewDecapsulationKey768(seed)
	if err != nil {
		log.Fatal(err)
	}
	der, err := asn1.Marshal(struct {
		Version    int
		Algo       struct{ Algorithm asn1.ObjectIdentifier }
		PrivateKey []byte
	}{Algo: struct{ Algorithm asn1.ObjectIdentifier }{oidMLKEM768}, PrivateKey: seed})
	if err != nil {
		log.Fatal(err)
	}
	// pem.Decode skips text before the BEGIN line, so the warning travels with the file and
	// the tool still reads it.
	body := append([]byte(pemPreamble), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})...)
	rel := writeFile("fixtures/keys/"+name+".pem", body)
	return mlkemKey{Rel: rel, Key: key}
}

// drCiphertext encrypts plaintext as a .dr file does: ML-KEM-768 capsule, then AES-256-GCM
// nonce, ciphertext and tag, keyed by the shared secret.
func drCiphertext(key *mlkem.DecapsulationKey768, label string, plaintext []byte) []byte {
	shared, capsule, err := mlkemtest.Encapsulate768(key.EncapsulationKey(), stream("mlkem-encaps/"+label, 32))
	if err != nil {
		log.Fatal(err)
	}
	blk, err := aes.NewCipher(shared)
	if err != nil {
		log.Fatal(err)
	}
	gcm, err := cipher.NewGCM(blk)
	if err != nil {
		log.Fatal(err)
	}
	nonce := stream("dr-nonce/"+label, gcm.NonceSize())
	return append(capsule, gcm.Seal(nonce, nonce, plaintext, nil)...)
}

// drFile is one .dr file: its envelope (dataB64 included) as JSON.
type drFile struct {
	Name     string
	Envelope wireEnvelope
	Data     []byte
}

// drFilesFor returns signer i's .dr files for round r (ECDSA, and EdDSA when present).
func drFilesFor(key mlkemKey, vaultID, signerName string, signer int, r round, previous string) []drFile {
	var files []drFile
	add := func(algo, curve string, payload any) {
		name := fmt.Sprintf("%s.%s.%s.%s.dr", signerName, r.RequestID, map[string]string{"ECDSA": "ecdsa", "EDDSA": "eddsa"}[algo], curve)
		env := wireEnvelope{
			FormatVersion: wireFormatVersion, KEMSuite: wireKEMSuite,
			VaultId: vaultID, RequestId: r.RequestID, PreviousRequestId: previous, Algo: algo, Curve: curve,
		}
		env.DataB64 = base64.StdEncoding.EncodeToString(drCiphertext(key.Key, vaultID+"/"+name, mustJSON(payload)))
		files = append(files, drFile{Name: name, Envelope: env, Data: mustJSON(env)})
	}
	add("ECDSA", "secp256k1", r.ecdsaPayload(vaultID, signer, true))
	if r.EdDSA != nil {
		add("EDDSA", "ed25519", r.eddsaPayload(vaultID, signer, true))
	}
	return files
}

func writeDR(dir string, files []drFile) []string {
	rels := make([]string, 0, len(files))
	for _, f := range files {
		rels = append(rels, writeFile(dir+"/"+f.Name, f.Data))
	}
	return rels
}

// bundleZip writes a Virtual Signer backup bundle: manifest.json (format 4 fields, declaring
// manifestVersion) at the root, then the .dr files under dr/{vaultId}/{signerId}/. Entries are
// stored, with no timestamps, so the bytes do not depend on the time or on the compressor.
func bundleZip(rel string, manifestVersion int, signerID, vaultID, currentRequestID string, files []drFile) string {
	type entry struct {
		path string
		data []byte
	}
	var entries []entry
	declared := make([]map[string]any, 0, len(files))
	for _, f := range files {
		p := fmt.Sprintf("dr/%s/%s/%s", vaultID, signerID, f.Name)
		sum := sha256.Sum256(f.Data)
		env := f.Envelope
		env.DataB64 = ""
		var envMap map[string]any
		if err := json.Unmarshal(mustJSON(env), &envMap); err != nil {
			log.Fatal(err)
		}
		delete(envMap, "dataB64")
		declared = append(declared, map[string]any{"path": p, "sha256": hex.EncodeToString(sum[:]), "bytes": len(f.Data), "envelope": envMap})
		entries = append(entries, entry{p, f.Data})
	}
	manifest, err := json.MarshalIndent(map[string]any{
		"formatVersion": manifestVersion,
		"createdAt":     "2026-01-01T00:00:00Z",
		"signerId":      signerID,
		"integrity": map[string]any{
			"status":           "ok",
			"vaults":           map[string]int{"ok": 1, "on_candidate": 0, "missing_share": 0, "orphan": 0, "indeterminate": 0, "corrupt_share": 0},
			"contentsVerified": true,
		},
		"wrappedKek": map[string]any{
			"parameter": "/example/signer/wrapped-key",
			"current":   base64.StdEncoding.EncodeToString([]byte("synthetic wrapped key")),
		},
		"vaults": []map[string]any{{"vaultId": vaultID, "integrity": "ok", "currentRequestId": currentRequestID, "files": declared}},
	}, "", "  ")
	if err != nil {
		log.Fatal(err)
	}

	var buf bytes.Buffer
	w := zip.NewWriter(&buf)
	for _, e := range append([]entry{{"manifest.json", manifest}}, entries...) {
		fw, err := w.CreateHeader(&zip.FileHeader{Name: e.path, Method: zip.Store})
		if err != nil {
			log.Fatal(err)
		}
		if _, err := fw.Write(e.data); err != nil {
			log.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		log.Fatal(err)
	}
	return writeFile(rel, buf.Bytes())
}

// --- cases --------------------------------------------------------------------------------------

type input struct {
	Path     string `json:"path"`
	Mnemonic string `json:"mnemonic,omitempty"`
}

type expect struct {
	Vault   string   `json:"vault,omitempty"`    // key in expected.json "vaults"
	HD      string   `json:"hd,omitempty"`       // key in expected.json "hd"
	Warning []string `json:"warnings,omitempty"` // warning codes the run must report
	Error   string   `json:"error,omitempty"`    // substring of the error, for negative cases
}

type testCase struct {
	Name        string   `json:"name"`
	Description string   `json:"description"`
	Inputs      []input  `json:"inputs"`
	Keys        []string `json:"keys,omitempty"`
	VaultID     string   `json:"vaultId"`
	Threshold   int      `json:"threshold,omitempty"`
	// RequestID is passed as -request-id (CLI) and requestIdOverride (browser API).
	RequestID string `json:"requestId,omitempty"`
	HDCSV     string `json:"hdCsv,omitempty"`
	// Keystore asks the binary check to also export an Ethereum V3 keystore and compare its
	// address.
	Keystore bool   `json:"keystore,omitempty"`
	Expect   expect `json:"expect"`
	// API is false when the browser UI cannot take these inputs (it accepts one ML-KEM key).
	API bool `json:"api"`
}

func files(rels ...[]string) []input {
	var out []input
	for _, group := range rels {
		for _, r := range group {
			out = append(out, input{Path: r})
		}
	}
	return out
}

func main() {
	root := flag.String("dir", "testdata/kat", "known-answer set directory")
	flag.Parse()
	outDir = *root

	raw, err := os.ReadFile(filepath.Join(outDir, "spec.json"))
	if err != nil {
		log.Fatal(err)
	}
	var sp spec
	if err := json.Unmarshal(raw, &sp); err != nil {
		log.Fatal(err)
	}
	if sp.FormatVersion != 1 {
		log.Fatalf("unsupported spec formatVersion %d", sp.FormatVersion)
	}
	domain = sp.Domain

	// Start from an empty fixtures dir, keeping the HD CSV the reference writes.
	keep := map[string][]byte{}
	for _, h := range sp.HD {
		b, err := os.ReadFile(filepath.Join(outDir, h.CSV))
		if err != nil {
			log.Fatalf("%s: run reference/kat_reference.py first: %v", h.CSV, err)
		}
		keep[h.CSV] = b
	}
	if err := os.RemoveAll(filepath.Join(outDir, "fixtures")); err != nil {
		log.Fatal(err)
	}
	for rel, b := range keep {
		writeFile(rel, b)
	}

	vaults := map[string]vaultKeys{}
	for _, v := range append(append([]specVault{}, sp.Vaults...), sp.NegativeVaults...) {
		k := vaultKeys{ID: v.ID, Name: v.Name, ECDSA: scalar(v.ECDSA.Label, v.ECDSA.Counter, order(secp))}
		if v.EdDSA != nil {
			k.EdDSA = scalar(v.EdDSA.Label, v.EdDSA.Counter, order(edwards))
		}
		vaults[v.ID] = k
	}
	vault := func(id string) vaultKeys {
		v, ok := vaults[id]
		if !ok {
			log.Fatalf("vault %s is not in spec.json", id)
		}
		return v
	}

	k1, k2, k3 := mlkemKeyFile("signer-key-1"), mlkemKeyFile("signer-key-2"), mlkemKeyFile("signer-key-3")
	unrelated := mlkemKeyFile("unrelated-key")

	var cases []testCase

	// Mobile v5: two rounds, the export names the current one; two of three signers.
	mv5 := vault("kat-mobile-v5")
	mv5Old, mv5Cur := newRound(mv5, "kat-mobile-v5-keygen", 2, 3), newRound(mv5, "kat-mobile-v5-reshare-1", 2, 3)
	var mv5Files []input
	for i := 0; i < 3; i++ {
		phrase := mnemonic(fmt.Sprintf("kat-mobile-v5/signer-%d", i+1))
		rel := mobileFile(fmt.Sprintf("fixtures/mobile-v5/signer-%d.json", i+1), phrase, mv5.ID, i, mv5Cur.RequestID,
			[]mobileRequest{{Round: mv5Old}, {Round: mv5Cur}})
		mv5Files = append(mv5Files, input{Path: rel, Mnemonic: phrase})
	}
	cases = append(cases, testCase{
		Name: "mobile-v5", Description: "mobile app v5 exports (threshold in the file), two reshares, current one named by the export; secp256k1 public key with a short Y coordinate",
		Inputs: mv5Files[:2], VaultID: mv5.ID, Expect: expect{Vault: mv5.ID}, API: true,
	})

	// Mobile v4: no threshold in the file, so -threshold is required.
	mv4 := vault("kat-mobile-v4")
	mv4Round := newRound(mv4, "kat-mobile-v4-keygen", 2, 2)
	var mv4Files []input
	for i := 0; i < 2; i++ {
		phrase := mnemonic(fmt.Sprintf("kat-mobile-v4/signer-%d", i+1))
		rel := mobileFile(fmt.Sprintf("fixtures/mobile-v4/signer-%d.json", i+1), phrase, mv4.ID, i, mv4Round.RequestID,
			[]mobileRequest{{Round: mv4Round, V4: true}})
		mv4Files = append(mv4Files, input{Path: rel, Mnemonic: phrase})
	}
	cases = append(cases, testCase{
		Name: "mobile-v4", Description: "mobile app v4 exports (no threshold in the file, given with -threshold)",
		Inputs: mv4Files, VaultID: mv4.ID, Threshold: 2, Expect: expect{Vault: mv4.ID}, API: true,
	})

	// Legacy: two vaults per file, reshare nonces 0 and 1 for one, an ECDSA-only vault for the other.
	lg, lgOnly := vault("kat-legacy"), vault("kat-legacy-ecdsa-only")
	lgRounds := map[int]round{0: newRound(lg, "nonce-0", 2, 3), 1: newRound(lg, "nonce-1", 2, 3)}
	lgOnlyRounds := map[int]round{3: newRound(lgOnly, "nonce-3", 2, 3)}
	var lgFiles []input
	for i := 0; i < 3; i++ {
		phrase := mnemonic(fmt.Sprintf("kat-legacy/signer-%d", i+1))
		rel := legacyFile(fmt.Sprintf("fixtures/legacy/signer-%d.json", i+1), phrase, i, []legacyVault{
			{ID: lg.ID, Name: lg.Name, ByNonce: lgRounds},
			{ID: lgOnly.ID, Name: lgOnly.Name, ByNonce: lgOnlyRounds, OldShape: true},
		})
		lgFiles = append(lgFiles, input{Path: rel, Mnemonic: phrase})
	}
	cases = append(cases,
		testCase{
			Name: "legacy", Description: "legacy mnemonic-encrypted exports, hex iv/tag, two vaults per file, reshare nonces 0 and 1 (the highest is used)",
			Inputs: lgFiles, VaultID: lg.ID, Expect: expect{Vault: lg.ID}, API: true,
		},
		testCase{
			Name: "legacy-ecdsa-only", Description: "legacy vault made before EdDSA: ECDSA shares only, so no EdDSA output",
			Inputs: lgFiles, VaultID: lgOnly.ID, Expect: expect{Vault: lgOnly.ID}, API: true,
		},
	)

	// Loose .dr files: keygen -> reshare-1 -> reshare-2 linked by previousRequestId. Reshare-2
	// (3 of 4) has one signer's files only, so the tool must fall back to reshare-1.
	dl := vault("kat-dr-loose")
	dlKeygen := newRound(dl, "kat-dr-loose-keygen", 2, 3)
	dlR1 := newRound(dl, "kat-dr-loose-reshare-1", 2, 3)
	dlR2 := newRound(dl, "kat-dr-loose-reshare-2", 3, 4)
	var dlKeygenRels, dlR1Rels, dlR2Rels []string
	for i := 0; i < 2; i++ {
		dlKeygenRels = append(dlKeygenRels, writeDR("fixtures/dr-loose", drFilesFor(k1, dl.ID, fmt.Sprintf("signer-%d", i+1), i, dlKeygen, ""))...)
	}
	for i := 0; i < 3; i++ {
		dlR1Rels = append(dlR1Rels, writeDR("fixtures/dr-loose", drFilesFor(k1, dl.ID, fmt.Sprintf("signer-%d", i+1), i, dlR1, dlKeygen.RequestID))...)
	}
	dlR2Rels = writeDR("fixtures/dr-loose", drFilesFor(k1, dl.ID, "signer-1", 0, dlR2, dlR1.RequestID))
	hdCSV := ""
	for _, h := range sp.HD {
		if h.Vault == dl.ID {
			hdCSV = h.CSV
		}
	}
	if hdCSV == "" {
		log.Fatal("spec.json: no HD set for kat-dr-loose")
	}
	cases = append(cases, testCase{
		Name: "dr-loose-fallback-hd", Description: "loose .dr files, reshare chain of three; the newest reshare is short of shares so the previous one is used; HD CSV for secp256k1 and Ed25519 paths; Ethereum V3 keystore export",
		Inputs: files(dlKeygenRels, dlR1Rels, dlR2Rels), Keys: []string{k1.Rel}, VaultID: dl.ID, HDCSV: hdCSV, Keystore: true,
		Expect: expect{Vault: dl.ID, HD: "kat-hd", Warning: []string{"reshare.fallback-older"}}, API: true,
	})

	// Several ML-KEM keys: each signer's files are encrypted to a different key.
	dm := vault("kat-dr-multikey")
	dmRound := newRound(dm, "kat-dr-multikey-keygen", 2, 3)
	var dmRels []string
	for i, k := range []mlkemKey{k1, k2, k3} {
		dmRels = append(dmRels, writeDR("fixtures/dr-multikey", drFilesFor(k, dm.ID, fmt.Sprintf("signer-%d", i+1), i, dmRound, ""))...)
	}
	cases = append(cases, testCase{
		Name: "dr-multikey", Description: "loose .dr files encrypted to three different ML-KEM-768 keys, all passed with -keys",
		Inputs: files(dmRels), Keys: []string{k1.Rel, k2.Rel, k3.Rel}, VaultID: dm.ID, Expect: expect{Vault: dm.ID}, API: false,
	})

	// Virtual Signer bundles, manifest format 4: two unlinked rounds that both have quorum. The
	// case names the round it expects with -request-id rather than relying on the manifest's
	// currentRequestId: the manifest is not signed, so the tool may refuse to let it choose
	// between unlinked rounds.
	vb := vault("kat-vs-bundle")
	vbOld, vbCur := newRound(vb, "kat-vs-bundle-keygen", 2, 2), newRound(vb, "kat-vs-bundle-reshare-1", 2, 2)
	var vbRels []string
	for i := 0; i < 2; i++ {
		signerID := fmt.Sprintf("kat-vs-signer-%d", i+1)
		fs := append(drFilesFor(k1, vb.ID, signerID, i, vbOld, ""), drFilesFor(k1, vb.ID, signerID, i, vbCur, "")...)
		vbRels = append(vbRels, bundleZip(fmt.Sprintf("fixtures/vs-bundle/signer-%d-backup.zip", i+1), 4, signerID, vb.ID, vbCur.RequestID, fs))
	}
	cases = append(cases, testCase{
		Name: "vs-bundle", Description: "Virtual Signer backup bundles (manifest format 4) holding two unlinked rounds; -request-id picks the current one",
		Inputs: files(vbRels), Keys: []string{k1.Rel}, VaultID: vb.ID, RequestID: vbCur.RequestID, Expect: expect{Vault: vb.ID}, API: true,
	})
	// The same bundles without -request-id. The manifest is not signed, so it must not choose
	// between two unlinked rounds that both have quorum: the tool refuses and prints no key.
	cases = append(cases, testCase{
		Name: "neg-vs-bundle-ambiguous", Description: "the vs-bundle inputs without -request-id: two unlinked rounds with quorum, which the unsigned manifest must not choose between",
		Inputs: files(vbRels), Keys: []string{k1.Rel}, VaultID: vb.ID, Expect: expect{Error: "ambiguous root request id"}, API: true,
	})

	// A bundle whose manifest declares a format version the tool does not read. The tool ignores
	// the manifest, says so, and reads the .dr files from their envelopes. The bundles hold the
	// current round only: without the manifest nothing names it among unlinked rounds.
	var vbFutureRels []string
	for i := 0; i < 2; i++ {
		signerID := fmt.Sprintf("kat-vs-signer-%d", i+1)
		vbFutureRels = append(vbFutureRels, bundleZip(fmt.Sprintf("fixtures/vs-bundle-manifest-v99/signer-%d-backup.zip", i+1), 99,
			signerID, vb.ID, vbCur.RequestID, drFilesFor(k1, vb.ID, signerID, i, vbCur, "")))
	}
	cases = append(cases, testCase{
		Name: "vs-bundle-manifest-unsupported", Description: "Virtual Signer bundles whose manifest declares format version 99: the manifest is ignored with manifest.ignored and the .dr files are read from their envelopes",
		Inputs: files(vbFutureRels), Keys: []string{k1.Rel}, VaultID: vb.ID,
		Expect: expect{Vault: vb.ID, Warning: []string{"manifest.ignored"}}, API: true,
	})

	// Mixed: one signer each from a mobile v5 export, a loose .dr file and a bundle; 3 of 3.
	mx := vault("kat-mixed")
	mxRound := newRound(mx, "kat-mixed-keygen", 3, 3)
	mxPhrase := mnemonic("kat-mixed/signer-1")
	mxMobile := mobileFile("fixtures/mixed/signer-1.json", mxPhrase, mx.ID, 0, mxRound.RequestID, []mobileRequest{{Round: mxRound}})
	mxDR := writeDR("fixtures/mixed", drFilesFor(k1, mx.ID, "signer-2", 1, mxRound, ""))
	mxBundle := bundleZip("fixtures/mixed/signer-3-backup.zip", 4, "kat-mixed-signer-3", mx.ID, mxRound.RequestID,
		drFilesFor(k1, mx.ID, "signer-3", 2, mxRound, ""))
	cases = append(cases, testCase{
		Name: "mixed", Description: "one signer each from a mobile v5 export, loose .dr files and a bundle, all needed (3 of 3)",
		Inputs: append([]input{{Path: mxMobile, Mnemonic: mxPhrase}}, files(mxDR, []string{mxBundle})...),
		Keys:   []string{k1.Rel}, VaultID: mx.ID, Expect: expect{Vault: mx.ID}, API: true,
	})

	// BONY-1942: the ECDSA public key's X coordinate and both private keys have a leading zero byte.
	lz := vault("kat-leading-zero")
	lzRound := newRound(lz, "kat-leading-zero-keygen", 2, 2)
	var lzRels [][]string
	for i := 0; i < 2; i++ {
		lzRels = append(lzRels, writeDR("fixtures/leading-zero", drFilesFor(k1, lz.ID, fmt.Sprintf("signer-%d", i+1), i, lzRound, "")))
	}
	cases = append(cases, testCase{
		Name: "leading-zero", Description: "BONY-1942: secp256k1 public key X coordinate, ECDSA private key and EdDSA private key each start with a zero byte",
		Inputs: files(lzRels...), Keys: []string{k1.Rel}, VaultID: lz.ID, Expect: expect{Vault: lz.ID}, API: true,
	})

	// --- negative cases ---
	negDir := "fixtures/negative"

	// One signer's files where two are needed.
	cases = append(cases, testCase{
		Name: "neg-below-threshold", Description: "one share of a 2-of-3 reshare",
		Inputs: files(dlR1Rels[:2]), Keys: []string{k1.Rel}, VaultID: dl.ID,
		Expect: expect{Error: "not enough shares at any reshare"}, API: true,
	})

	// A valid phrase that belongs to another signer.
	cases = append(cases, testCase{
		Name: "neg-wrong-mnemonic", Description: "a valid 24-word phrase, but not the one the file was encrypted with",
		Inputs: []input{mv5Files[0], {Path: mv5Files[1].Path, Mnemonic: mv5Files[2].Mnemonic}}, VaultID: mv5.ID,
		Expect: expect{Error: "(on decrypt)"}, API: true,
	})

	// An ML-KEM key that none of the files were encrypted to.
	cases = append(cases, testCase{
		Name: "neg-wrong-mlkem-key", Description: ".dr files with an ML-KEM-768 key they were not encrypted to",
		Inputs: files(lzRels...), Keys: []string{unrelated.Rel}, VaultID: lz.ID,
		Expect: expect{Error: "AES-GCM decryption failed"}, API: true,
	})

	// .dr ciphertext damaged after the ML-KEM capsule.
	lzSigner1 := drFilesFor(k1, lz.ID, "signer-1", 0, lzRound, "")[0]
	damaged := func(name string, f func([]byte) []byte) string {
		env := lzSigner1.Envelope
		ct, err := base64.StdEncoding.DecodeString(env.DataB64)
		if err != nil {
			log.Fatal(err)
		}
		env.DataB64 = base64.StdEncoding.EncodeToString(f(append([]byte(nil), ct...)))
		return writeFile(negDir+"/"+name, mustJSON(env))
	}
	truncated := damaged("truncated.signer-1.ecdsa.secp256k1.dr", func(ct []byte) []byte { return ct[:len(ct)-40] })
	tampered := damaged("tampered.signer-1.ecdsa.secp256k1.dr", func(ct []byte) []byte { ct[1088+12+5] ^= 0x01; return ct })
	lzRest := lzRels[1]
	cases = append(cases,
		testCase{
			Name: "neg-truncated-dr", Description: ".dr file whose ciphertext lost its last 40 bytes",
			Inputs: files([]string{truncated}, lzRest), Keys: []string{k1.Rel}, VaultID: lz.ID,
			Expect: expect{Error: "AES-GCM decryption failed"}, API: true,
		},
		testCase{
			Name: "neg-tampered-dr", Description: ".dr file with one ciphertext bit flipped",
			Inputs: files([]string{tampered}, lzRest), Keys: []string{k1.Rel}, VaultID: lz.ID,
			Expect: expect{Error: "AES-GCM decryption failed"}, API: true,
		},
	)

	// Mobile export ciphertext damaged.
	mobileDamaged := func(name string, f func([]byte) []byte) string {
		raw, err := os.ReadFile(filepath.Join(outDir, mv5Files[0].Path))
		if err != nil {
			log.Fatal(err)
		}
		var doc map[string]map[string]map[string]any
		if err := json.Unmarshal(raw, &doc); err != nil {
			log.Fatal(err)
		}
		req := doc["vaults"][mv5.ID]["requests"].(map[string]any)[mv5Cur.RequestID].(map[string]any)
		ct, err := base64.StdEncoding.DecodeString(req["ciphertext"].(string))
		if err != nil {
			log.Fatal(err)
		}
		req["ciphertext"] = base64.StdEncoding.EncodeToString(f(ct))
		return writeFile(negDir+"/"+name, mustJSON(doc))
	}
	mTrunc := mobileDamaged("truncated-mobile-v5.json", func(ct []byte) []byte { return ct[:len(ct)/2] })
	mTamp := mobileDamaged("tampered-mobile-v5.json", func(ct []byte) []byte { ct[7] ^= 0x80; return ct })
	cases = append(cases,
		testCase{
			Name: "neg-truncated-mobile", Description: "mobile v5 export whose ciphertext was cut in half",
			Inputs: []input{{Path: mTrunc, Mnemonic: mv5Files[0].Mnemonic}, mv5Files[1]}, VaultID: mv5.ID,
			Expect: expect{Error: "(on decrypt)"}, API: true,
		},
		testCase{
			Name: "neg-tampered-mobile", Description: "mobile v5 export with one ciphertext bit flipped",
			Inputs: []input{{Path: mTamp, Mnemonic: mv5Files[0].Mnemonic}, mv5Files[1]}, VaultID: mv5.ID,
			Expect: expect{Error: "(on decrypt)"}, API: true,
		},
	)

	// A .dr envelope from a future format version.
	future := lzSigner1.Envelope
	future.FormatVersion = 2
	futureRel := writeFile(negDir+"/future-version.signer-1.ecdsa.secp256k1.dr", mustJSON(future))
	cases = append(cases, testCase{
		Name: "neg-unsupported-version", Description: ".dr envelope declaring format version 2",
		Inputs: files([]string{futureRel}, lzRest), Keys: []string{k1.Rel}, VaultID: lz.ID,
		Expect: expect{Error: "declares envelope format version 2"}, API: true,
	})

	// Shares that reconstruct a key other than the public key they carry: the tool must refuse
	// before it prints anything.
	other := vaultKeys{
		ID:    "kat-neg-other",
		ECDSA: scalar("kat-neg-other/ecdsa", 0, order(secp)),
		EdDSA: scalar("kat-neg-other/eddsa", 0, order(edwards)),
	}
	otherPubs := newRound(other, "other", 2, 2)
	for _, tc := range []struct{ name, algo string }{{"ecdsa", "ECDSA"}, {"eddsa", "EdDSA"}} {
		v := vault("kat-neg-pubkey-" + tc.name)
		r := newRound(v, v.ID+"-keygen", 2, 2)
		if tc.name == "ecdsa" {
			r.ECDSAPub = otherPubs.ECDSAPub
		} else {
			r.EdDSAPub = otherPubs.EdDSAPub
		}
		var rels []string
		for i := 0; i < 2; i++ {
			rels = append(rels, writeDR(negDir+"/pubkey-mismatch-"+tc.name, drFilesFor(k1, v.ID, fmt.Sprintf("signer-%d", i+1), i, r, ""))...)
		}
		cases = append(cases, testCase{
			Name: "neg-pubkey-mismatch-" + tc.name, Description: "shares that reconstruct a key other than the " + tc.algo + " public key they carry",
			Inputs: files(rels), Keys: []string{k1.Rel}, VaultID: v.ID,
			Expect: expect{Error: "recovered " + tc.algo + " public key"}, API: true,
		})
	}

	// The same check for shares that come from a mobile export: a v5 export whose ECDSA shares
	// carry another key's public key.
	mp := vault("kat-neg-pubkey-mobile")
	mpRound := newRound(mp, mp.ID+"-keygen", 2, 2)
	mpRound.ECDSAPub = otherPubs.ECDSAPub
	var mpFiles []input
	for i := 0; i < 2; i++ {
		phrase := mnemonic(fmt.Sprintf("%s/signer-%d", mp.ID, i+1))
		rel := mobileFile(fmt.Sprintf("%s/pubkey-mismatch-mobile/signer-%d.json", negDir, i+1), phrase, mp.ID, i, mpRound.RequestID,
			[]mobileRequest{{Round: mpRound}})
		mpFiles = append(mpFiles, input{Path: rel, Mnemonic: phrase})
	}
	cases = append(cases, testCase{
		Name: "neg-pubkey-mismatch-mobile", Description: "mobile v5 exports whose shares reconstruct a key other than the ECDSA public key they carry",
		Inputs: mpFiles, VaultID: mp.ID, Expect: expect{Error: "recovered ECDSA public key"}, API: true,
	})

	doc := map[string]any{
		"comment":       "PUBLIC TEST DATA, never fund these keys. Generated by gen/main.go from spec.json; do not edit by hand.",
		"formatVersion": 1,
		"cases":         cases,
	}
	out, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		log.Fatal(err)
	}
	writeFile("cases.json", append(out, '\n'))
}
