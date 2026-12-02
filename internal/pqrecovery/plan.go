// Copyright (C) 2021 io finnet group, inc.
// SPDX-License-Identifier: AGPL-3.0-or-later
// Full license text available in LICENSE file in repository root.

package pqrecovery

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"math/big"

	"github.com/IoFinnet/io-vault-disaster-recovery-cli/internal/prawnsframe"
)

const (
	AssetNative              = "native"
	AssetQualifiedERC20      = "qualified-erc20"
	TokenRevertOnFailure     = "revert-on-failure"
	erc20TransferSelectorHex = "a9059cbb"
)

// Plan is the complete operator-approved offline action. Quantities use the
// strict decimal/minimal-hex string form implemented by prawnsframe.Number.
// Every transfer must use ApprovedDestination, and its position is preserved.
type Plan struct {
	ChainID               prawnsframe.Number `json:"chainId"`
	Factory               prawnsframe.Hex    `json:"factory"`
	Implementation        prawnsframe.Hex    `json:"implementation"`
	PublicKey             prawnsframe.Hex    `json:"publicKey"`
	RecoveredFrameAccount prawnsframe.Hex    `json:"recoveredFrameAccount"`
	Nonce                 prawnsframe.Number `json:"nonce"`
	Deployed              bool               `json:"deployed"`
	MaxFeePerGas          prawnsframe.Number `json:"maxFeePerGas"`
	MaxPriorityFeePerGas  prawnsframe.Number `json:"maxPriorityFeePerGas"`
	ApprovedDestination   prawnsframe.Hex    `json:"approvedDestination"`
	Transfers             []Transfer         `json:"transfers"`
}

// Transfer describes either native coin or a qualified ERC-20 transfer. The
// qualified path intentionally accepts only tokens independently approved as
// reverting on failure. Direct ERC-20 calls cannot detect a false return value.
type Transfer struct {
	Asset          string             `json:"asset"`
	Token          prawnsframe.Hex    `json:"token,omitempty"`
	Destination    prawnsframe.Hex    `json:"destination"`
	Amount         prawnsframe.Number `json:"amount"`
	Gas            prawnsframe.Number `json:"gas"`
	TokenSemantics string             `json:"tokenSemantics,omitempty"`
}

// PreparedPlan contains the canonical frame preparation and validated public
// values. PreparePlan performs every semantic rejection before authority state
// is opened or a recovery index can be reserved. Action is an owned,
// qualification-safe projection of the approved transfer plan.
type PreparedPlan struct {
	Frame     *prawnsframe.Prepared
	PublicKey [32]byte
	Sender    prawnsframe.Address
	Action    ApprovedAction
}

// ApprovedAction exposes only values that have passed PreparePlan validation.
type ApprovedAction struct {
	ChainID             uint64
	Factory             prawnsframe.Address
	Implementation      prawnsframe.Address
	Deployed            bool
	MaxFee              *big.Int // signed max_fee total transaction fee budget
	ApprovedDestination prawnsframe.Address
	Transfers           []ApprovedTransfer
}

// ApprovedTransfer is one validated transfer used by the qualification harness.
type ApprovedTransfer struct {
	Asset       string
	Token       prawnsframe.Address
	Destination prawnsframe.Address
	Amount      *big.Int
	Gas         uint64
}

// ParsePlan rejects unknown fields and trailing values before validating and
// preparing the canonical transaction.
func ParsePlan(data []byte) (*PreparedPlan, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var plan Plan
	if err := dec.Decode(&plan); err != nil {
		return nil, fmt.Errorf("invalid PQ recovery plan: %w", err)
	}
	if err := dec.Decode(new(json.RawMessage)); err != io.EOF {
		return nil, fmt.Errorf("invalid PQ recovery plan: trailing data")
	}
	return PreparePlan(plan)
}

func exactAddress(name string, in []byte) (prawnsframe.Address, error) {
	var out prawnsframe.Address
	if len(in) != len(out) {
		return out, fmt.Errorf("%s must be exactly 20 bytes", name)
	}
	copy(out[:], in)
	if out == (prawnsframe.Address{}) {
		return out, fmt.Errorf("%s must not be the zero address", name)
	}
	return out, nil
}

func uint64Quantity(name string, q prawnsframe.Number) (uint64, error) {
	if q.Int == nil || !q.IsUint64() {
		return 0, fmt.Errorf("%s is required and must fit uint64", name)
	}
	return q.Uint64(), nil
}

func positiveUint256(name string, q prawnsframe.Number) (*big.Int, error) {
	if q.Int == nil || q.Sign() <= 0 || q.BitLen() > 256 {
		return nil, fmt.Errorf("%s is required and must be a positive uint256", name)
	}
	return new(big.Int).Set(q.Int), nil
}

func erc20TransferData(destination prawnsframe.Address, amount *big.Int) []byte {
	selector, _ := hex.DecodeString(erc20TransferSelectorHex)
	out := make([]byte, 4+32+32)
	copy(out, selector)
	copy(out[4+12:4+32], destination[:])
	amount.FillBytes(out[4+32 : 4+64])
	return out
}

// PreparePlan validates the account, fees, destination, transfer semantics,
// order and gas, then always requests one atomic SENDER group.
func PreparePlan(plan Plan) (*PreparedPlan, error) {
	if len(plan.PublicKey) != 32 {
		return nil, fmt.Errorf("publicKey must be exactly 32 bytes")
	}
	var publicKey [32]byte
	copy(publicKey[:], plan.PublicKey)
	factory, err := exactAddress("factory", plan.Factory)
	if err != nil {
		return nil, err
	}
	implementation, err := exactAddress("implementation", plan.Implementation)
	if err != nil {
		return nil, err
	}
	approved, err := exactAddress("approvedDestination", plan.ApprovedDestination)
	if err != nil {
		return nil, err
	}
	recovered, err := exactAddress("recoveredFrameAccount", plan.RecoveredFrameAccount)
	if err != nil {
		return nil, err
	}
	chainID, err := uint64Quantity("chainId", plan.ChainID)
	if err != nil || chainID == 0 {
		return nil, fmt.Errorf("chainId is required and must be a nonzero uint64")
	}
	nonce, err := uint64Quantity("nonce", plan.Nonce)
	if err != nil {
		return nil, err
	}
	maxFee, err := positiveUint256("maxFeePerGas", plan.MaxFeePerGas)
	if err != nil {
		return nil, err
	}
	if plan.MaxPriorityFeePerGas.Int == nil || plan.MaxPriorityFeePerGas.Sign() < 0 || plan.MaxPriorityFeePerGas.BitLen() > 256 {
		return nil, fmt.Errorf("maxPriorityFeePerGas is required and must be a uint256")
	}
	priorityFee := new(big.Int).Set(plan.MaxPriorityFeePerGas.Int)
	if priorityFee.Cmp(maxFee) > 0 {
		return nil, fmt.Errorf("maxPriorityFeePerGas must not exceed maxFeePerGas")
	}
	if len(plan.Transfers) == 0 {
		return nil, fmt.Errorf("transfers must contain at least one approved transfer")
	}

	calls := make([]prawnsframe.Call, 0, len(plan.Transfers))
	action := ApprovedAction{
		ChainID: chainID, Factory: factory, Implementation: implementation,
		Deployed: plan.Deployed, MaxFee: new(big.Int).Set(maxFee), ApprovedDestination: approved,
		Transfers: make([]ApprovedTransfer, 0, len(plan.Transfers)),
	}
	for i, transfer := range plan.Transfers {
		destination, err := exactAddress(fmt.Sprintf("transfers[%d].destination", i), transfer.Destination)
		if err != nil {
			return nil, err
		}
		if destination != approved {
			return nil, fmt.Errorf("transfers[%d].destination differs from approvedDestination", i)
		}
		amount, err := positiveUint256(fmt.Sprintf("transfers[%d].amount", i), transfer.Amount)
		if err != nil {
			return nil, err
		}
		gas, err := uint64Quantity(fmt.Sprintf("transfers[%d].gas", i), transfer.Gas)
		if err != nil || gas < prawnsframe.MinCallGas || gas > prawnsframe.MaxCallGas {
			return nil, fmt.Errorf("transfers[%d].gas must be between %d and %d", i, prawnsframe.MinCallGas, prawnsframe.MaxCallGas)
		}
		call := prawnsframe.Call{To: destination, Value: amount, Gas: gas}
		approvedTransfer := ApprovedTransfer{
			Asset: transfer.Asset, Destination: destination,
			Amount: new(big.Int).Set(amount), Gas: gas,
		}
		switch transfer.Asset {
		case AssetNative:
			if len(transfer.Token) != 0 || transfer.TokenSemantics != "" {
				return nil, fmt.Errorf("transfers[%d]: native transfer must not carry token fields", i)
			}
		case AssetQualifiedERC20:
			token, err := exactAddress(fmt.Sprintf("transfers[%d].token", i), transfer.Token)
			if err != nil {
				return nil, err
			}
			if transfer.TokenSemantics != TokenRevertOnFailure {
				return nil, fmt.Errorf("transfers[%d]: unsupported token semantics %q; only independently qualified revert-on-failure tokens are accepted", i, transfer.TokenSemantics)
			}
			call.To = token
			call.Value = new(big.Int)
			call.Data = erc20TransferData(destination, amount)
			approvedTransfer.Token = token
		default:
			return nil, fmt.Errorf("transfers[%d]: unsupported asset %q", i, transfer.Asset)
		}
		calls = append(calls, call)
		action.Transfers = append(action.Transfers, approvedTransfer)
	}

	tx := prawnsframe.Transaction{
		Config:      prawnsframe.Config{ChainID: chainID, Factory: factory, Implementation: implementation},
		PublicKey:   publicKey,
		Nonce:       nonce,
		Deployed:    plan.Deployed,
		MaxFee:      maxFee,
		PriorityFee: priorityFee,
		AtomicCalls: true,
		Calls:       calls,
	}
	prepared, err := prawnsframe.Prepare(tx)
	if err != nil {
		return nil, err
	}
	if prepared.Sender != recovered {
		return nil, fmt.Errorf("recoveredFrameAccount does not match the account derived from factory, implementation and publicKey")
	}
	return &PreparedPlan{Frame: prepared, PublicKey: publicKey, Sender: recovered, Action: action}, nil
}
