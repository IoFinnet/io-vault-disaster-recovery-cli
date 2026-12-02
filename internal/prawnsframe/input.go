// Copyright © 2026 io finnet group, inc
//
// This file is part of io finnet's tss-lib. The full copyright notice, including
// terms governing use, modification, and redistribution, is contained in the
// file LICENSE at the root of the source code distribution tree.

package prawnsframe

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"math/big"
	"strings"
)

// Input is the approved action as the CLI and callers supply it. Every
// quantity is a decimal digit string or a 0x-prefixed minimal hex string;
// addresses, the public key and calldata are 0x-prefixed hex of exact
// width. Unknown fields are rejected so an approved object cannot carry
// fields the builder ignores.
type Input struct {
	ChainID              Number      `json:"chainId"`
	Factory              Hex         `json:"factory"`
	Implementation       Hex         `json:"implementation"`
	PublicKey            Hex         `json:"publicKey"`
	Nonce                Number      `json:"nonce"`
	Deployed             bool        `json:"deployed"`
	MaxFeePerGas         Number      `json:"maxFeePerGas"`
	MaxPriorityFeePerGas Number      `json:"maxPriorityFeePerGas"`
	AtomicCalls          bool        `json:"atomicCalls,omitempty"`
	Calls                []InputCall `json:"calls"`
}

// InputCall is one ordered SENDER call.
type InputCall struct {
	To    Hex    `json:"to"`
	Value Number `json:"value"`
	Data  Hex    `json:"data"`
	Gas   Number `json:"gas"`
}

// Number is an unsigned integer given as a JSON string (decimal or minimal 0x hex).
type Number struct{ *big.Int }

func (q *Number) UnmarshalJSON(b []byte) error {
	var s string
	if err := json.Unmarshal(b, &s); err != nil {
		return fmt.Errorf("%w: quantity must be a string", ErrInput)
	}
	v, ok := new(big.Int), false
	switch {
	case strings.HasPrefix(s, "0x"):
		digits := s[2:]
		if digits == "" || (len(digits) > 1 && digits[0] == '0') {
			return fmt.Errorf("%w: hex quantity %q is not minimal", ErrInput, s)
		}
		if strings.TrimLeft(digits, "0123456789abcdefABCDEF") != "" {
			return fmt.Errorf("%w: quantity %q", ErrInput, s)
		}
		v, ok = v.SetString(digits, 16)
	case s != "" && (len(s) == 1 || s[0] != '0'):
		for _, c := range s {
			if c < '0' || c > '9' {
				return fmt.Errorf("%w: quantity %q", ErrInput, s)
			}
		}
		v, ok = v.SetString(s, 10)
	}
	if !ok || v.Sign() < 0 {
		return fmt.Errorf("%w: quantity %q", ErrInput, s)
	}
	q.Int = v
	return nil
}

func (q Number) u64(name string) (uint64, error) {
	if q.Int == nil || !q.IsUint64() {
		return 0, fmt.Errorf("%w: %s out of range", ErrInput, name)
	}
	return q.Uint64(), nil
}

// Hex is 0x-prefixed bytes.
type Hex []byte

func (h *Hex) UnmarshalJSON(b []byte) error {
	var s string
	if err := json.Unmarshal(b, &s); err != nil || !strings.HasPrefix(s, "0x") || len(s)%2 != 0 {
		return fmt.Errorf("%w: hex field", ErrInput)
	}
	out, err := hex.DecodeString(s[2:])
	if err != nil {
		return fmt.Errorf("%w: hex field", ErrInput)
	}
	*h = out
	return nil
}

func address(name string, h Hex) (Address, error) {
	var a Address
	if len(h) != len(a) {
		return a, fmt.Errorf("%w: %s must be 20 bytes", ErrInput, name)
	}
	copy(a[:], h)
	return a, nil
}

// ParseInput decodes a strict JSON object into a Transaction.
func ParseInput(data []byte) (Transaction, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var in Input
	if err := dec.Decode(&in); err != nil {
		return Transaction{}, fmt.Errorf("%w: %v", ErrInput, err)
	}
	if err := dec.Decode(new(json.RawMessage)); err != io.EOF {
		return Transaction{}, fmt.Errorf("%w: trailing data", ErrInput)
	}
	return in.Transaction()
}

// Transaction converts the validated input.
func (in Input) Transaction() (Transaction, error) {
	var tx Transaction
	var err error
	if tx.Config.ChainID, err = in.ChainID.u64("chainId"); err != nil {
		return tx, err
	}
	if tx.Config.Factory, err = address("factory", in.Factory); err != nil {
		return tx, err
	}
	if tx.Config.Implementation, err = address("implementation", in.Implementation); err != nil {
		return tx, err
	}
	if len(in.PublicKey) != 32 {
		return tx, fmt.Errorf("%w: publicKey must be 32 bytes", ErrInput)
	}
	copy(tx.PublicKey[:], in.PublicKey)
	if tx.Nonce, err = in.Nonce.u64("nonce"); err != nil {
		return tx, err
	}
	tx.Deployed = in.Deployed
	tx.AtomicCalls = in.AtomicCalls
	if in.MaxFeePerGas.Int == nil || in.MaxPriorityFeePerGas.Int == nil {
		return tx, fmt.Errorf("%w: fees are required", ErrInput)
	}
	tx.MaxFee, tx.PriorityFee = new(big.Int).Set(in.MaxFeePerGas.Int), new(big.Int).Set(in.MaxPriorityFeePerGas.Int)
	for i, c := range in.Calls {
		call := Call{Data: bytes.Clone(c.Data)}
		if call.To, err = address(fmt.Sprintf("calls[%d].to", i), c.To); err != nil {
			return tx, err
		}
		if c.Value.Int == nil {
			return tx, fmt.Errorf("%w: calls[%d].value is required", ErrInput, i)
		}
		call.Value = new(big.Int).Set(c.Value.Int)
		if call.Gas, err = c.Gas.u64(fmt.Sprintf("calls[%d].gas", i)); err != nil {
			return tx, err
		}
		tx.Calls = append(tx.Calls, call)
	}
	return tx, nil
}
