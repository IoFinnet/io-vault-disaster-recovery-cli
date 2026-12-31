// Copyright (C) 2021 io finnet group, inc.
// SPDX-License-Identifier: AGPL-3.0-or-later
// Full license text available in LICENSE file in repository root.

//go:build ignore

// Command genvectors wrote ../vectors.json with go-ethereum v1.17.0, before the recovery tool
// stopped depending on it. The tests in internal/eth check that the replacement code produces
// the same bytes.
//
// It is kept to show how the vectors were made. To run it again, add go-ethereum back to a
// scratch copy of the module (go get github.com/ethereum/go-ethereum@v1.17.0), then, from the
// repository root:
//
//	go run ./internal/eth/testdata/genvectors/main.go > /tmp/vectors.json
//
// The addresses come out the same on every run. The keystores do not: go-ethereum draws the
// salt and IV from crypto/rand. So vectors.json is only ever extended with new entries from a
// run, and the entries already in it are kept as they are.
//
// Each address is computed twice, with the code the tool used (x/crypto Keccak and EIP-55 from
// go-ethereum's common package) and with go-ethereum's own crypto.PubkeyToAddress, and the run
// stops if the two differ. That way the vectors do not rest only on the Keccak implementation
// the new code also uses.
//
// All keys are synthetic: they are small scalars or derived from a fixed label with SHA-256,
// and hold nothing.
package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/big"
	"os"

	"github.com/decred/dcrd/dcrec/secp256k1/v4"
	"github.com/ethereum/go-ethereum/accounts/keystore"
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/google/uuid"
	"golang.org/x/crypto/sha3"
)

type addressVector struct {
	PrivateKey string `json:"privateKey"`
	PublicKey  string `json:"publicKey"` // uncompressed, 65 bytes
	Address    string `json:"address"`   // EIP-55, as the tool printed it
}

type keystoreVector struct {
	PrivateKey string `json:"privateKey"`
	Address    string `json:"address"`
	Password   string `json:"password"`
	ID         string `json:"id"`
	ScryptN    int    `json:"scryptN"`
	ScryptP    int    `json:"scryptP"`
	JSON       string `json:"json"` // the exact bytes keystore.EncryptKey returned
}

type vectors struct {
	Generator string           `json:"generator"`
	Addresses []addressVector  `json:"addresses"`
	Keystores []keystoreVector `json:"keystores"`
}

// key returns a synthetic private key derived from a label.
func key(label string) *secp256k1.PrivateKey {
	sum := sha256.Sum256([]byte("dr-cli eth vector " + label))
	return secp256k1.PrivKeyFromBytes(sum[:])
}

// keyFromInt returns the private key with the given scalar.
func keyFromInt(d *big.Int) *secp256k1.PrivateKey {
	var b [32]byte
	d.FillBytes(b[:])
	return secp256k1.PrivKeyFromBytes(b[:])
}

// toolAddress is the address code the recovery tool used with go-ethereum. It also checks the
// result against go-ethereum's crypto.PubkeyToAddress, which hashes with its own Keccak.
func toolAddress(pub *secp256k1.PublicKey) string {
	h := sha3.NewLegacyKeccak256()
	h.Write(pub.SerializeUncompressed()[1:])
	sum := h.Sum(nil)
	addr := common.HexToAddress("0x" + common.Bytes2Hex(sum[12:])).Hex()
	if geth := crypto.PubkeyToAddress(*pub.ToECDSA()).Hex(); geth != addr {
		panic(fmt.Sprintf("address mismatch: tool code %s, go-ethereum %s", addr, geth))
	}
	return addr
}

// leadingZero returns the first key, derived from the label and a counter, whose public key
// has a zero first byte in its X (coord 0) or Y (coord 1) coordinate. A careless encoding
// that drops leading zeros would hash 63 bytes instead of 64 for these keys.
func leadingZero(label string, coord int) *secp256k1.PrivateKey {
	for i := 0; ; i++ {
		k := key(fmt.Sprintf("%s %d", label, i))
		if k.PubKey().SerializeUncompressed()[1+32*coord] == 0 {
			return k
		}
	}
}

func main() {
	var out vectors
	out.Generator = "github.com/ethereum/go-ethereum v1.17.0"

	n := secp256k1.S256().N
	shortSeed := sha256.Sum256([]byte("dr-cli eth vector short"))
	keys := []*secp256k1.PrivateKey{
		keyFromInt(big.NewInt(1)),
		keyFromInt(big.NewInt(2)),
		keyFromInt(new(big.Int).Sub(n, big.NewInt(1))),
		// Scalars with leading zero bytes: the keystore pads them to 32 bytes.
		keyFromInt(new(big.Int).Rsh(new(big.Int).SetBytes(shortSeed[:]), 8)),
		keyFromInt(new(big.Int).Lsh(big.NewInt(0x1234567), 100)),
	}
	for i := 0; i < 64; i++ {
		keys = append(keys, key(fmt.Sprintf("address %d", i)))
	}
	// Added later: public keys whose X or Y coordinate starts with a zero byte.
	keys = append(keys,
		leadingZero("leading zero x", 0),
		leadingZero("leading zero y", 1),
	)
	for _, k := range keys {
		pub := k.PubKey()
		out.Addresses = append(out.Addresses, addressVector{
			PrivateKey: hex.EncodeToString(k.Serialize()),
			PublicKey:  hex.EncodeToString(pub.SerializeUncompressed()),
			Address:    toolAddress(pub),
		})
	}

	type ksCase struct {
		key      *secp256k1.PrivateKey
		password string
		n, p     int
	}
	cases := []ksCase{
		{key("keystore 0"), "correct horse battery staple", keystore.LightScryptN, keystore.LightScryptP},
		{key("keystore 1"), "pässwörd with ünïcode and \"quotes\" <tags> & \\", keystore.LightScryptN, keystore.LightScryptP},
		{key("keystore 2"), "x", keystore.LightScryptN, keystore.LightScryptP},
		{keyFromInt(new(big.Int).Lsh(big.NewInt(0x1234567), 100)), "leading zeros in the scalar", keystore.LightScryptN, keystore.LightScryptP},
		{keyFromInt(big.NewInt(1)), "scalar one", keystore.LightScryptN, keystore.LightScryptP},
		// The parameters the recovery tool uses.
		{key("keystore standard"), "standard scrypt parameters", keystore.StandardScryptN, keystore.StandardScryptP},
	}
	for i, c := range cases {
		id := uuid.NewSHA1(uuid.NameSpaceOID, []byte(fmt.Sprintf("dr-cli keystore vector %d", i)))
		addr := toolAddress(c.key.PubKey())
		ks, err := keystore.EncryptKey(&keystore.Key{
			Id:         id,
			Address:    common.HexToAddress(addr),
			PrivateKey: c.key.ToECDSA(),
		}, c.password, c.n, c.p)
		if err != nil {
			panic(err)
		}
		// The file must open again with go-ethereum.
		back, err := keystore.DecryptKey(ks, c.password)
		if err != nil || back.PrivateKey.D.Cmp(c.key.ToECDSA().D) != 0 {
			panic(fmt.Sprintf("round trip failed for case %d: %v", i, err))
		}
		out.Keystores = append(out.Keystores, keystoreVector{
			PrivateKey: hex.EncodeToString(c.key.Serialize()),
			Address:    addr,
			Password:   c.password,
			ID:         id.String(),
			ScryptN:    c.n,
			ScryptP:    c.p,
			JSON:       string(ks),
		})
	}

	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	if err := enc.Encode(out); err != nil {
		panic(err)
	}
}
