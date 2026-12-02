// Copyright (C) 2021 io finnet group, inc.
// SPDX-License-Identifier: AGPL-3.0-or-later
// Full license text available in LICENSE file in repository root.

// Package pqqualification submits an already signed PRAWNS frame transaction
// to a controlled devnet RPC and records qualification evidence. It contains no
// signer or recovery-authority integration.
package pqqualification

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"math/big"
	"strings"
)

const (
	SpecVersion = 1

	ScenarioSuccess              = "success"
	ScenarioLastTransferReverts  = "last-transfer-reverts"
	ScenarioFirstTransferReverts = "first-transfer-reverts"
)

// Spec pins every externally supplied identity needed before submission. The
// selected block is a fixed number, never a moving tag.
type Spec struct {
	SchemaVersion          int    `json:"schemaVersion"`
	Network                string `json:"network"`
	Scenario               string `json:"scenario"`
	ChainID                string `json:"chainId"`
	GenesisHash            string `json:"genesisHash"`
	SelectedBlockNumber    string `json:"selectedBlockNumber"`
	SelectedBlockHash      string `json:"selectedBlockHash"`
	ClientVersion          string `json:"clientVersion"`
	ClientRevision         string `json:"clientRevision"`
	Verifier               string `json:"verifier"`
	Account                string `json:"account"`
	ExpectedPayer          string `json:"expectedPayer"`
	FactoryCodeHash        string `json:"factoryCodeHash"`
	ImplementationCodeHash string `json:"implementationCodeHash"`
	AccountRuntimeCodeHash string `json:"accountRuntimeCodeHash"`
}

func strictJSON(data []byte, out any) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(out); err != nil {
		return err
	}
	if err := dec.Decode(new(json.RawMessage)); err != io.EOF {
		return fmt.Errorf("trailing data")
	}
	return nil
}

// ParseSpec decodes and validates a qualification specification.
func ParseSpec(data []byte) (Spec, error) {
	var spec Spec
	if err := strictJSON(data, &spec); err != nil {
		return spec, fmt.Errorf("invalid qualification spec: %w", err)
	}
	if spec.SchemaVersion != SpecVersion {
		return spec, fmt.Errorf("qualification spec schemaVersion must be %d", SpecVersion)
	}
	if spec.Network != "devnet-0" {
		return spec, fmt.Errorf("qualification network must be devnet-0")
	}
	switch spec.Scenario {
	case ScenarioSuccess, ScenarioLastTransferReverts, ScenarioFirstTransferReverts:
	default:
		return spec, fmt.Errorf("unsupported qualification scenario %q", spec.Scenario)
	}
	if _, err := parseUint64Quantity("chainId", spec.ChainID); err != nil {
		return spec, err
	}
	if _, err := canonicalBlockNumber(spec.SelectedBlockNumber); err != nil {
		return spec, err
	}
	for name, value := range map[string]string{
		"genesisHash": spec.GenesisHash, "selectedBlockHash": spec.SelectedBlockHash,
		"factoryCodeHash": spec.FactoryCodeHash, "implementationCodeHash": spec.ImplementationCodeHash,
		"accountRuntimeCodeHash": spec.AccountRuntimeCodeHash,
	} {
		if _, err := fixedHex(name, value, 32); err != nil {
			return spec, err
		}
	}
	for name, value := range map[string]string{
		"verifier": spec.Verifier, "account": spec.Account, "expectedPayer": spec.ExpectedPayer,
	} {
		if _, err := fixedHex(name, value, 20); err != nil {
			return spec, err
		}
	}
	if spec.ClientVersion == "" || spec.ClientRevision == "" {
		return spec, fmt.Errorf("clientVersion and clientRevision are required")
	}
	if !strings.Contains(spec.ClientVersion, spec.ClientRevision) {
		return spec, fmt.Errorf("clientVersion does not contain clientRevision")
	}
	return spec, nil
}

func fixedHex(name, value string, size int) ([]byte, error) {
	if len(value) != 2+2*size || !strings.HasPrefix(value, "0x") {
		return nil, fmt.Errorf("%s must be 0x-prefixed %d-byte hex", name, size)
	}
	out, err := hex.DecodeString(value[2:])
	if err != nil {
		return nil, fmt.Errorf("%s must be hexadecimal", name)
	}
	return out, nil
}

func parseQuantity(name, value string) (*big.Int, error) {
	if value == "" {
		return nil, fmt.Errorf("%s is required", name)
	}
	base, digits := 10, value
	if strings.HasPrefix(value, "0x") {
		base, digits = 16, value[2:]
		if digits == "" || (len(digits) > 1 && digits[0] == '0') {
			return nil, fmt.Errorf("%s must be a minimal quantity", name)
		}
	} else if len(value) > 1 && value[0] == '0' {
		return nil, fmt.Errorf("%s must be a minimal quantity", name)
	}
	if digits == "" {
		return nil, fmt.Errorf("%s is required", name)
	}
	out, ok := new(big.Int).SetString(digits, base)
	if !ok || out.Sign() < 0 || out.BitLen() > 256 {
		return nil, fmt.Errorf("%s must be a uint256 quantity", name)
	}
	return out, nil
}

func parseUint64Quantity(name, value string) (uint64, error) {
	out, err := parseQuantity(name, value)
	if err != nil || !out.IsUint64() {
		return 0, fmt.Errorf("%s must be a uint64 quantity", name)
	}
	return out.Uint64(), nil
}

func canonicalBlockNumber(value string) (string, error) {
	n, err := parseQuantity("selectedBlockNumber", value)
	if err != nil {
		return "", err
	}
	if !strings.HasPrefix(value, "0x") {
		return "0x" + n.Text(16), nil
	}
	return "0x" + strings.ToLower(value[2:]), nil
}

func lowerHex(value string) string { return strings.ToLower(value) }
