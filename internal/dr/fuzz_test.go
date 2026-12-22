// Copyright (C) 2021 io finnet group, inc.
// SPDX-License-Identifier: AGPL-3.0-or-later
// Full license text available in LICENSE file in repository root.

package dr

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/mlkem"
	"encoding/asn1"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"testing"
)

// Fuzz targets for the .dr and mobile parsers. Invariants: no panic, and an input is either
// refused with an error or decodes to shares that convert without one. The key is synthetic
// and fixed, derived from a constant seed, so runs are reproducible.

// fuzzSeed is the fixed, synthetic ML-KEM-768 seed of the fuzz key. It protects nothing.
var fuzzSeed = bytes.Repeat([]byte{0x5a}, mlkem768SeedLen)

func fuzzKey(tb testing.TB) (*mlkem.DecapsulationKey768, []byte) {
	tb.Helper()
	key, err := mlkem.NewDecapsulationKey768(fuzzSeed)
	if err != nil {
		tb.Fatal(err)
	}
	der, err := asn1.Marshal(mlkemPKCS8PrivateKeyInfo{
		Algo: mlkemAlgorithmIdentifier{Algorithm: oidMLKEM768}, PrivateKey: fuzzSeed,
	})
	if err != nil {
		tb.Fatal(err)
	}
	return key, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
}

// sealForFuzz encrypts plaintext to key as a .dr dataB64 payload. The AES-GCM nonce is fixed:
// the key is synthetic and every result is thrown away.
func sealForFuzz(tb testing.TB, key *mlkem.DecapsulationKey768, plaintext []byte) []byte {
	tb.Helper()
	secret, capsule := key.EncapsulationKey().Encapsulate()
	blk, err := aes.NewCipher(secret)
	if err != nil {
		tb.Fatal(err)
	}
	gcm, err := cipher.NewGCM(blk)
	if err != nil {
		tb.Fatal(err)
	}
	nonce := make([]byte, gcm.NonceSize())
	return append(capsule, gcm.Seal(nonce, nonce, plaintext, nil)...)
}

const (
	fuzzECDSAPayload = `{"Data":[{"Xi":1,"ShareID":2,"ECDSAPub":{"Curve":"secp256k1","Coords":[` +
		`55066263022277343669578718895168534326250603453777594175500187360389116729240,` +
		`32670510020758816978083085130507043184471273380659243275938904335757337482424]}}],"VaultId":"v","Threshold":2}`
	fuzzEdDSAPayload = `{"Data":[{"Xi":3,"ShareID":4,"EDDSAPub":null}],"VaultId":"v","Threshold":2}`
)

// FuzzDecryptAndParseEnvelope feeds arbitrary bytes as a whole .dr file.
func FuzzDecryptAndParseEnvelope(f *testing.F) {
	key, keyPEM := fuzzKey(f)
	for _, algo := range []string{"ECDSA", "EDDSA", "other"} {
		env, err := json.Marshal(FileEnvelope{
			VaultId: "v", RequestId: "r", Algo: algo, Curve: "secp256k1",
			DataB64: base64.StdEncoding.EncodeToString(sealForFuzz(f, key, []byte(fuzzECDSAPayload))),
		})
		if err != nil {
			f.Fatal(err)
		}
		f.Add(env)
	}
	f.Add([]byte(`{"formatVersion":2,"dataB64":"AA=="}`))
	f.Add([]byte(`{"kemSuite":"x","dataB64":"AA=="}`))
	f.Add([]byte(`{"dataB64":"!!"}`))
	f.Add([]byte(`[[[[[[`))
	f.Add([]byte{})

	f.Fuzz(func(t *testing.T, raw []byte) {
		parsed, err := DecryptAndParse(keyPEM, raw)
		if err != nil {
			return
		}
		convertParsed(t, parsed)
	})
}

// FuzzDecryptAndParsePayload encrypts arbitrary bytes to the fuzz key, so the fuzzer explores
// the decrypted payload parser behind a valid AEAD.
func FuzzDecryptAndParsePayload(f *testing.F) {
	key, keyPEM := fuzzKey(f)
	f.Add([]byte(fuzzECDSAPayload), true)
	f.Add([]byte(fuzzEdDSAPayload), false)
	f.Add([]byte(`{"Data":[null],"VaultId":"v","Threshold":1}`), true)
	f.Add([]byte(`{"Data":[{"ECDSAPub":{"Curve":"ed25519","Coords":[1,2]}}]}`), true)
	f.Add([]byte(`null`), false)

	f.Fuzz(func(t *testing.T, payload []byte, ecdsa bool) {
		algo := "EDDSA"
		if ecdsa {
			algo = "ECDSA"
		}
		env, err := json.Marshal(FileEnvelope{
			VaultId: "v", RequestId: "r", Algo: algo,
			DataB64: base64.StdEncoding.EncodeToString(sealForFuzz(t, key, payload)),
		})
		if err != nil {
			t.Fatal(err)
		}
		parsed, err := DecryptAndParse(keyPEM, env)
		if err != nil {
			return
		}
		convertParsed(t, parsed)
	})
}

// convertParsed runs the share conversion the pipeline runs on a parsed .dr file.
func convertParsed(t *testing.T, parsed *Parsed) {
	t.Helper()
	switch parsed.Kind {
	case KindECDSA:
		if parsed.ECDSA == nil {
			t.Fatal("ECDSA kind without ECDSA shares")
		}
		_, _ = parsed.ECDSA.ToECDSASaveData()
	case KindEdDSA:
		if parsed.EdDSA == nil {
			t.Fatal("EdDSA kind without EdDSA shares")
		}
		_, _ = parsed.EdDSA.ToEdDSASaveData()
	default:
		t.Fatalf("parsed without error into kind %d", parsed.Kind)
	}
}

// FuzzMobileSharePayload feeds arbitrary bytes as a decrypted mobile v4/v5 request payload.
func FuzzMobileSharePayload(f *testing.F) {
	share := base64.StdEncoding.EncodeToString([]byte(fuzzECDSAPayload))
	f.Add([]byte(`{"threshold":2,"shares":[{"algorithm":"ECDSA","curve":"Secp256k1","data":"` + share + `"}]}`))
	f.Add([]byte(`[{"algorithm":"ECDSA","curve":"Secp256k1","data":"` + share + `"}]`))
	f.Add([]byte(`[{"algorithm":"EDDSA","data":"e30="}]`))
	f.Add([]byte(`{"threshold":-1,"shares":[]}`))
	f.Add([]byte(`  [`))

	f.Fuzz(func(t *testing.T, raw []byte) {
		parsed, err := ParseMobileSharePayload(raw)
		if err != nil {
			return
		}
		if parsed.VaultId == "" {
			t.Fatal("parsed without error but without a vault id")
		}
		if parsed.HasThreshold && parsed.Threshold < 1 {
			t.Fatalf("threshold %d reported as present", parsed.Threshold)
		}
	})
}

// FuzzMLKEMPrivateKeyPEM feeds arbitrary bytes as the private key PEM.
func FuzzMLKEMPrivateKeyPEM(f *testing.F) {
	key, keyPEM := fuzzKey(f)
	raw := sealForFuzz(f, key, []byte("x"))
	f.Add(keyPEM)
	f.Add([]byte("-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n"))
	f.Add([]byte("not a pem"))

	f.Fuzz(func(t *testing.T, pemBytes []byte) {
		plaintext, err := DecryptFile(pemBytes, raw)
		if err == nil && string(plaintext) != "x" {
			t.Fatalf("decrypted to %q with a different key", plaintext)
		}
	})
}
