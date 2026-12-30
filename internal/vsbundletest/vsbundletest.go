// Copyright (C) 2021 io finnet group, inc.
// SPDX-License-Identifier: AGPL-3.0-or-later
// Full license text available in LICENSE file in repository root.

// Package vsbundletest builds synthetic Virtual Signer backup bundles for tests: real
// ML-KEM-768 encrypted .dr files carrying freshly generated VSS shares, and a manifest.json in
// the shape `signerctl share backup` writes for a given format version. Every key and share is
// generated per test run. Import it from _test.go files only.
package vsbundletest

import (
	"archive/zip"
	"crypto/aes"
	"crypto/cipher"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha256"
	"encoding/asn1"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"os"
	"path/filepath"
	"testing"

	"github.com/IoFinnet/io-vault-disaster-recovery-cli/internal/dr"
	"github.com/iofinnet/tss-lib/v3/crypto"
	"github.com/iofinnet/tss-lib/v3/crypto/vss"
	"github.com/iofinnet/tss-lib/v3/tss"
	"github.com/stretchr/testify/require"
)

// oidMLKEM768 is the ML-KEM-768 algorithm identifier (2.16.840.1.101.3.4.4.2) the PKCS#8
// private key PEM carries.
var oidMLKEM768 = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 4, 2}

// NewKey generates an ML-KEM-768 key pair and returns it with its PKCS#8 private key PEM.
func NewKey(t testing.TB) (*mlkem.DecapsulationKey768, []byte) {
	t.Helper()
	priv, err := mlkem.GenerateKey768()
	require.NoError(t, err)

	der, err := asn1.Marshal(struct {
		Version    int
		Algo       struct{ Algorithm asn1.ObjectIdentifier }
		PrivateKey []byte
	}{
		Algo:       struct{ Algorithm asn1.ObjectIdentifier }{oidMLKEM768},
		PrivateKey: priv.Bytes(),
	})
	require.NoError(t, err)
	return priv, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
}

// DRFile returns the bytes of a .dr file: the envelope with payload, JSON-encoded and
// encrypted to pub, in dataB64. Every call encrypts afresh, so the same payload yields
// different bytes each time.
func DRFile(t testing.TB, pub *mlkem.EncapsulationKey768, envelope dr.FileEnvelope, payload any) []byte {
	t.Helper()
	plaintext, err := json.Marshal(payload)
	require.NoError(t, err)

	sharedSecret, kemCiphertext := pub.Encapsulate()
	block, err := aes.NewCipher(sharedSecret)
	require.NoError(t, err)
	gcm, err := cipher.NewGCM(block)
	require.NoError(t, err)
	nonce := make([]byte, gcm.NonceSize())
	_, err = io.ReadFull(rand.Reader, nonce)
	require.NoError(t, err)

	envelope.DataB64 = base64.StdEncoding.EncodeToString(append(kemCiphertext, gcm.Seal(nonce, nonce, plaintext, nil)...))
	raw, err := json.Marshal(envelope)
	require.NoError(t, err)
	return raw
}

// ECDSARound is one keygen or reshare of an ECDSA (secp256k1) key: its secret and one VSS
// share per signer.
type ECDSARound struct {
	Secret    *big.Int
	Pub       *crypto.ECPoint
	Shares    vss.Shares
	Threshold int
}

// NewECDSARound splits a fresh random secp256k1 secret into n shares, any threshold of which
// reconstruct it.
func NewECDSARound(t testing.TB, threshold, n int) ECDSARound {
	t.Helper()
	ec := tss.S256()
	indexes := make([]*big.Int, n)
	for i := range indexes {
		indexes[i] = big.NewInt(int64(i + 1))
	}
	var secret *big.Int
	for secret == nil || secret.Sign() == 0 {
		var err error
		secret, err = rand.Int(rand.Reader, ec.Params().N)
		require.NoError(t, err)
	}
	commitments, shares, err := vss.Create(ec, threshold-1, secret, indexes)
	require.NoError(t, err)
	return ECDSARound{Secret: secret, Pub: commitments[0], Shares: shares, Threshold: threshold}
}

// ShareFile returns signer i's share of this round as a bundle file at the path the Virtual
// Signer uses: dr/{vaultId}/{signerId}/{requestId}.ecdsa.secp256k1.dr.
func (r ECDSARound) ShareFile(t testing.TB, pub *mlkem.EncapsulationKey768, i int, vaultID, signerID, requestID, previousRequestID string) File {
	t.Helper()
	envelope := dr.FileEnvelope{
		FormatVersion: 1, KEMSuite: "ML-KEM-768+AES-256-GCM",
		VaultId: vaultID, RequestId: requestID, PreviousRequestId: previousRequestID,
		Algo: "ECDSA", Curve: "secp256k1",
	}
	payload := &dr.ECDSASharesAndVaultId{
		Data: []*dr.ECDSAShare{{
			Xi: r.Shares[i].Share, ShareID: r.Shares[i].ID,
			ECDSAPub: &dr.ECPoint{Curve: "secp256k1", Coords: [2]*big.Int{r.Pub.X(), r.Pub.Y()}},
		}},
		VaultId:   vaultID,
		Threshold: r.Threshold,
	}
	return File{
		Path:     fmt.Sprintf("dr/%s/%s/%s.ecdsa.secp256k1.dr", vaultID, signerID, requestID),
		Data:     DRFile(t, pub, envelope, payload),
		Envelope: &envelope,
	}
}

// File is one .dr file of a bundle.
type File struct {
	Path     string
	Data     []byte
	Envelope *dr.FileEnvelope // recorded in the manifest minus dataB64; nil when unparsable
	Problems []string
	// ArchiveData, when set, is written to the zip instead of Data, while the manifest still
	// describes Data: a file changed after the backup was made.
	ArchiveData []byte
	// NotInArchive leaves the file out of the zip while the manifest still lists it, as the
	// signer does for file-too-large (with an empty sha256 and zero bytes).
	NotInArchive bool
}

// Vault is one vaults[] entry of a manifest.
type Vault struct {
	ID               string
	Integrity        string // "" means ok
	CurrentRequestID string
	Files            []File
}

// Manifest describes a manifest.json. FormatVersion selects the fields written: 3 adds
// wrappedKek, 4 adds integrity.contentsVerified / contentsError and the corrupt_share count.
type Manifest struct {
	FormatVersion    int
	SignerID         string
	IntegrityStatus  string // "" means ok
	IntegrityError   string
	ContentsVerified bool
	ContentsError    string
	Vaults           []Vault
}

// JSON renders the manifest as `signerctl share backup` writes it for m.FormatVersion.
func (m Manifest) JSON(t testing.TB) []byte {
	t.Helper()

	status := m.IntegrityStatus
	if status == "" {
		status = "ok"
	}
	counts := map[string]int{"ok": 0, "on_candidate": 0, "missing_share": 0, "orphan": 0, "indeterminate": 0}
	if m.FormatVersion >= 4 {
		counts["corrupt_share"] = 0
	}

	vaults := make([]map[string]any, 0, len(m.Vaults))
	for _, v := range m.Vaults {
		integrity := v.Integrity
		if integrity == "" {
			integrity = "ok"
		}
		counts[integrity]++

		files := make([]map[string]any, 0, len(v.Files))
		for _, f := range v.Files {
			entry := map[string]any{"path": f.Path, "sha256": "", "bytes": 0}
			if !f.NotInArchive {
				sum := sha256.Sum256(f.Data)
				entry["sha256"] = hex.EncodeToString(sum[:])
				entry["bytes"] = len(f.Data)
			}
			if f.Envelope != nil {
				envelope := *f.Envelope
				envelope.DataB64 = ""
				raw, err := json.Marshal(envelope)
				require.NoError(t, err)
				var verbatim map[string]any
				require.NoError(t, json.Unmarshal(raw, &verbatim))
				delete(verbatim, "dataB64")
				entry["envelope"] = verbatim
			}
			if len(f.Problems) > 0 {
				entry["problems"] = f.Problems
			}
			files = append(files, entry)
		}

		vault := map[string]any{"vaultId": v.ID, "integrity": integrity, "files": files}
		if v.CurrentRequestID != "" {
			vault["currentRequestId"] = v.CurrentRequestID
		}
		vaults = append(vaults, vault)
	}

	integrity := map[string]any{"status": status}
	if status == "unavailable" {
		integrity["error"] = m.IntegrityError
	} else {
		integrity["vaults"] = counts
	}
	if m.FormatVersion >= 4 {
		integrity["contentsVerified"] = m.ContentsVerified
		if m.ContentsError != "" {
			integrity["contentsError"] = m.ContentsError
		}
	}

	doc := map[string]any{
		"formatVersion": m.FormatVersion,
		"createdAt":     "2026-01-01T00:00:00Z",
		"signerId":      m.SignerID,
		"integrity":     integrity,
		"vaults":        vaults,
	}
	if m.FormatVersion >= 3 {
		doc["wrappedKek"] = map[string]any{
			"parameter": "/example/signer/wrapped-key",
			"current":   base64.StdEncoding.EncodeToString([]byte("synthetic wrapped key")),
		}
	}

	raw, err := json.MarshalIndent(doc, "", "  ")
	require.NoError(t, err)
	return raw
}

// WriteZip writes a bundle zip at zipPath: manifestJSON at the root, then every file of every
// vault (honouring ArchiveData and NotInArchive). It returns zipPath.
func WriteZip(t testing.TB, zipPath string, manifestJSON []byte, vaults []Vault) string {
	t.Helper()
	out, err := os.OpenFile(zipPath, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	require.NoError(t, err)
	defer out.Close()

	w := zip.NewWriter(out)
	write := func(name string, data []byte) {
		fw, err := w.Create(name)
		require.NoError(t, err)
		_, err = fw.Write(data)
		require.NoError(t, err)
	}
	write("manifest.json", manifestJSON)
	for _, v := range vaults {
		for _, f := range v.Files {
			if f.NotInArchive {
				continue
			}
			data := f.Data
			if f.ArchiveData != nil {
				data = f.ArchiveData
			}
			write(f.Path, data)
		}
	}
	require.NoError(t, w.Close())
	return zipPath
}

// Scenario is one vault held by two signers with threshold 2, backed up as one bundle per
// signer. Each bundle carries the signer's share of two rounds, an older keygen (OldRequestID)
// and the current reshare (CurrentRequestID), and every manifest names the current one. In a
// scenario from NewScenario the current round's envelopes link back to the old one through
// previousRequestId, so the files alone order the rounds. NewUnlinkedScenario leaves that link
// out, as in files written before envelope versioning, and then nothing the tool may trust
// orders the rounds.
type Scenario struct {
	Key       *mlkem.DecapsulationKey768
	KeyPEM    []byte
	VaultID   string
	Old       ECDSARound
	Current   ECDSARound
	Manifests []Manifest // one per signer; tests may change them before WriteZips
	// CurrentPrevious is the previousRequestId of the current round's envelopes: OldRequestID,
	// or "" in an unlinked scenario. Tests that rewrite a current-round file pass it on.
	CurrentPrevious string
}

const (
	ScenarioVaultID  = "0190a1b2-0000-7000-8000-00000000a001"
	OldRequestID     = "0190a1b2-0000-7000-8000-00000000b001"
	CurrentRequestID = "0190a1b2-0000-7000-8000-00000000b002"
)

// NewScenario builds the two signers' manifests at formatVersion version, with the current
// round linked to the old one.
func NewScenario(t testing.TB, version int) *Scenario {
	t.Helper()
	return newScenario(t, version, OldRequestID)
}

// NewUnlinkedScenario is NewScenario with no previousRequestId link between the rounds.
func NewUnlinkedScenario(t testing.TB, version int) *Scenario {
	t.Helper()
	return newScenario(t, version, "")
}

func newScenario(t testing.TB, version int, currentPrevious string) *Scenario {
	t.Helper()
	const threshold, signers = 2, 2

	key, keyPEM := NewKey(t)
	s := &Scenario{
		Key: key, KeyPEM: keyPEM, VaultID: ScenarioVaultID,
		Old:             NewECDSARound(t, threshold, signers),
		Current:         NewECDSARound(t, threshold, signers),
		CurrentPrevious: currentPrevious,
	}
	for i := 0; i < signers; i++ {
		signerID := fmt.Sprintf("0190a1b2-0000-7000-8000-00000000c00%d", i+1)
		s.Manifests = append(s.Manifests, Manifest{
			FormatVersion:    version,
			SignerID:         signerID,
			ContentsVerified: true,
			Vaults: []Vault{{
				ID:               s.VaultID,
				CurrentRequestID: CurrentRequestID,
				Files: []File{
					s.Old.ShareFile(t, key.EncapsulationKey(), i, s.VaultID, signerID, OldRequestID, ""),
					s.Current.ShareFile(t, key.EncapsulationKey(), i, s.VaultID, signerID, CurrentRequestID, currentPrevious),
				},
			}},
		})
	}
	return s
}

// WriteZips writes one bundle zip per signer into dir and returns their paths.
func (s *Scenario) WriteZips(t testing.TB, dir string) []string {
	t.Helper()
	paths := make([]string, 0, len(s.Manifests))
	for i, m := range s.Manifests {
		zipPath := filepath.Join(dir, fmt.Sprintf("backup-signer%d.zip", i+1))
		paths = append(paths, WriteZip(t, zipPath, m.JSON(t), m.Vaults))
	}
	return paths
}
