// Copyright © 2026 io finnet group, inc
//
// This file is part of io finnet's tss-lib. The full copyright notice, including
// terms governing use, modification, and redistribution, is contained in the
// file LICENSE at the root of the source code distribution tree.

// Package prawnsframe builds Daisugi devnet-0 native frame transactions
// (EIP-8141 type 0x06) for a LeanSphincsFrameAccount offline: the unsigned
// envelope with its signature placeholder, the canonical signing preimage
// in which every empty-msg witness carries its signature length instead of
// its bytes, the 32-byte signing hash M, and the signed envelope once the
// 7,740-byte leanSPHINCS signature is attached. It holds no keys and makes
// no network calls. The encoding follows the wallet's native-protocol.mjs
// at AA-PQ b0324a3 and Nethermind's FrameTxSigHash (Q-51, D-70).
package prawnsframe

import (
	"bytes"
	"errors"
	"fmt"
	"math/big"

	"golang.org/x/crypto/sha3"
)

const (
	// TxType is the frame transaction type byte.
	TxType = 0x06
	// SignatureSize is the leanSPHINCS signature the account verifies.
	SignatureSize = 7740
	// CreateGas and CreateStateGas budget the factory's createAccount frame.
	CreateGas      = 80000
	CreateStateGas = 450000
	// VerifyGas is the EIP-8141 public-mempool validation limit.
	VerifyGas = 100000
	// MinCallGas, MaxCallGas and MaxCallData bound a SENDER call frame.
	MinCallGas  = 21000
	MaxCallGas  = 5000000
	MaxCallData = 4096

	frameDefault    = 0
	frameVerify     = 1
	frameSender     = 2
	verifyFlags     = 3
	atomicBatchFlag = 0x04 // EIP-8141: continue this batch through the next frame
)

var (
	// createAccount(bytes32,bytes32) selector.
	createAccountSelector = []byte{0x18, 0x38, 0x15, 0xc8}
	// EIP-1167 dispatcher around the implementation, then the 32 key bytes.
	runtimePrefix  = mustHex("363d3d373d3d3d363d73")
	runtimeSuffix  = mustHex("5af43d82803e903d91602b57fd5bf3")
	creationPrefix = mustHex("3d604d80600a3d3981f3")
)

func mustHex(s string) []byte {
	out := make([]byte, len(s)/2)
	for i := range out {
		fmt.Sscanf(s[2*i:2*i+2], "%02x", &out[i])
	}
	return out
}

// Keccak256 is the legacy Keccak the chain uses, not FIPS SHA3.
func Keccak256(parts ...[]byte) (out [32]byte) {
	h := sha3.NewLegacyKeccak256()
	for _, p := range parts {
		h.Write(p)
	}
	h.Sum(out[:0])
	return
}

// Address is a fixed-width account address.
type Address [20]byte

// Config names the network and its deployed factory and implementation.
type Config struct {
	ChainID        uint64
	Factory        Address
	Implementation Address
}

// Call is one SENDER frame in order. Gas is used for both frame gas values.
type Call struct {
	To    Address
	Value *big.Int
	Data  []byte
	Gas   uint64
}

// Transaction is the approved action. Every field is part of what the
// approver signs off; the builder adds nothing the caller did not supply.
type Transaction struct {
	Config      Config
	PublicKey   [32]byte // PK.seed || PK.root
	Nonce       uint64
	Deployed    bool     // true once the account exists; false adds the creation frame
	MaxFee      *big.Int // total transaction fee budget encoded as max_fee
	PriorityFee *big.Int
	AtomicCalls bool // group the SENDER calls so an EVM failure reverts their effects together
	Calls       []Call
}

// Prepared is the owned result of Prepare.
type Prepared struct {
	Sender   Address
	Unsigned []byte   // 0x06 envelope with a zero 7,740-byte placeholder
	Preimage []byte   // 0x06 envelope with the placeholder replaced by its length
	Digest   [32]byte // M = Keccak-256(Preimage)
	payload  Item
}

// Signed is the owned result of Attach.
type Signed struct {
	Raw  []byte
	Hash [32]byte
}

var (
	ErrInput     = errors.New("invalid frame input")
	ErrSignature = errors.New("invalid signature")
	ErrChanged   = errors.New("transaction changed after preparation")
)

// AccountRuntime is the clone runtime: dispatcher, implementation, key.
func AccountRuntime(implementation Address, publicKey [32]byte) []byte {
	b := append([]byte{}, runtimePrefix...)
	b = append(b, implementation[:]...)
	b = append(b, runtimeSuffix...)
	return append(b, publicKey[:]...)
}

// AccountAddress derives the sender by CREATE2 from the factory, salt zero
// and the creation code of the clone runtime.
func AccountAddress(cfg Config, publicKey [32]byte) Address {
	initCode := append(append([]byte{}, creationPrefix...), AccountRuntime(cfg.Implementation, publicKey)...)
	codeHash := Keccak256(initCode)
	var salt [32]byte
	sum := Keccak256([]byte{0xff}, cfg.Factory[:], salt[:], codeHash[:])
	var out Address
	copy(out[:], sum[12:])
	return out
}

func validUint256(value *big.Int) bool {
	return value != nil && value.Sign() >= 0 && value.BitLen() <= 256
}

func check(cond bool, format string, args ...any) error {
	if !cond {
		return fmt.Errorf("%w: %s", ErrInput, fmt.Sprintf(format, args...))
	}
	return nil
}

// Prepare validates the approved action and builds the envelope, the
// canonical signing preimage and M.
func Prepare(tx Transaction) (*Prepared, error) {
	if err := check(tx.Config.ChainID != 0, "chain id"); err != nil {
		return nil, err
	}
	if err := check(tx.Config.Factory != (Address{}) && tx.Config.Implementation != (Address{}), "factory and implementation"); err != nil {
		return nil, err
	}
	if err := check(validUint256(tx.MaxFee) && tx.MaxFee.Sign() > 0 && validUint256(tx.PriorityFee), "fees"); err != nil {
		return nil, err
	}
	if err := check(len(tx.Calls) >= 1, "at least one call"); err != nil {
		return nil, err
	}
	sender := AccountAddress(tx.Config, tx.PublicKey)
	frames := []Item{}
	if !tx.Deployed {
		data := append([]byte{}, createAccountSelector...)
		data = append(data, tx.PublicKey[:]...)
		data = append(data, make([]byte, 32)...)
		frames = append(frames, List(QuantityU64(frameDefault), QuantityU64(0), Str(tx.Config.Factory[:]), List(QuantityU64(CreateGas), QuantityU64(CreateStateGas)), QuantityU64(0), Str(data)))
	}
	frames = append(frames, List(QuantityU64(frameVerify), QuantityU64(verifyFlags), Str(sender[:]), List(QuantityU64(VerifyGas), QuantityU64(0)), QuantityU64(0), Str(nil)))
	for i, c := range tx.Calls {
		if err := check(validUint256(c.Value), "call %d value", i); err != nil {
			return nil, err
		}
		if err := check(c.Gas >= MinCallGas && c.Gas <= MaxCallGas, "call %d gas", i); err != nil {
			return nil, err
		}
		if err := check(len(c.Data) <= MaxCallData, "call %d data", i); err != nil {
			return nil, err
		}
		var flags uint64
		if tx.AtomicCalls && i+1 < len(tx.Calls) {
			flags = atomicBatchFlag
		}
		frames = append(frames, List(QuantityU64(frameSender), QuantityU64(flags), Str(c.To[:]), List(QuantityU64(c.Gas), QuantityU64(c.Gas)), Quantity(c.Value), Str(append([]byte{}, c.Data...))))
	}
	placeholder := make([]byte, SignatureSize)
	witness := List(Str(nil), Str(nil), Str(nil), Str(placeholder))
	payload := List(QuantityU64(tx.Config.ChainID), List(), QuantityU64(tx.Nonce), Str(sender[:]), List(frames...), List(witness), List(Quantity(tx.MaxFee), Quantity(tx.PriorityFee)), List())
	p := &Prepared{Sender: sender, Unsigned: Envelope(payload), payload: payload}
	p.Preimage = SigningPreimage(payload)
	p.Digest = Keccak256(p.Preimage)
	return p, nil
}

// Envelope is 0x06 || RLP(payload).
func Envelope(payload Item) []byte { return append([]byte{TxType}, Encode(payload)...) }

// SigningPreimage projects a payload for hashing: for every witness whose
// msg (index 2) is empty, the signature (index 3) is replaced by the
// minimal encoding of its byte length. Witnesses with an explicit msg and
// every other field are kept as they are.
func SigningPreimage(payload Item) []byte {
	canonical := clone(payload)
	if len(canonical.List) > 5 {
		for i, w := range canonical.List[5].List {
			if len(w.List) == 4 && len(w.List[2].Bytes) == 0 && w.List[2].List == nil {
				w.List[3] = QuantityU64(uint64(len(w.List[3].Bytes)))
				canonical.List[5].List[i] = w
			}
		}
	}
	return Envelope(canonical)
}

func clone(it Item) Item {
	out := Item{Bytes: bytes.Clone(it.Bytes)}
	if it.List != nil {
		out.List = make([]Item, len(it.List))
		for i, x := range it.List {
			out.List[i] = clone(x)
		}
	}
	return out
}

// Attach replaces only the designated placeholder with the signature,
// recomputes the preimage and M, compares them with the prepared values
// and returns the signed envelope and its transaction hash.
func Attach(p *Prepared, signature []byte) (*Signed, error) {
	if p == nil || len(p.payload.List) != 8 {
		return nil, fmt.Errorf("%w: missing preparation", ErrInput)
	}
	if len(signature) != SignatureSize {
		return nil, fmt.Errorf("%w: expected %d bytes, got %d", ErrSignature, SignatureSize, len(signature))
	}
	payload := clone(p.payload)
	payload.List[5].List[0].List[3] = Str(bytes.Clone(signature))
	preimage := SigningPreimage(payload)
	if !bytes.Equal(preimage, p.Preimage) || Keccak256(preimage) != p.Digest {
		return nil, ErrChanged
	}
	raw := Envelope(payload)
	return &Signed{Raw: raw, Hash: Keccak256(raw)}, nil
}

// ValidateEnvelope verifies that raw is the exact signed form of p. It accepts
// no changes outside the one signature placeholder and returns an owned copy
// of the signature for cryptographic verification by the caller.
func ValidateEnvelope(p *Prepared, raw []byte) (*Signed, []byte, error) {
	if p == nil || len(raw) < 2 || raw[0] != TxType {
		return nil, nil, fmt.Errorf("%w: signed envelope type", ErrInput)
	}
	payload, err := Decode(raw[1:])
	if err != nil || len(payload.List) != 8 || len(payload.List[5].List) != 1 || len(payload.List[5].List[0].List) != 4 {
		return nil, nil, fmt.Errorf("%w: signed envelope encoding", ErrInput)
	}
	signature := payload.List[5].List[0].List[3]
	if signature.List != nil || len(signature.Bytes) != SignatureSize {
		return nil, nil, fmt.Errorf("%w: signed envelope witness", ErrSignature)
	}
	signed, err := Attach(p, signature.Bytes)
	if err != nil {
		return nil, nil, err
	}
	if !bytes.Equal(raw, signed.Raw) {
		return nil, nil, ErrChanged
	}
	return signed, bytes.Clone(signature.Bytes), nil
}
