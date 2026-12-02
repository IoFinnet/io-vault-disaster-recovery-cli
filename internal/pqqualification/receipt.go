// Copyright (C) 2021 io finnet group, inc.
// SPDX-License-Identifier: AGPL-3.0-or-later
// Full license text available in LICENSE file in repository root.

package pqqualification

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/IoFinnet/io-vault-disaster-recovery-cli/internal/pqrecovery"
)

func rawField(object map[string]json.RawMessage, name string, required bool) (json.RawMessage, error) {
	value, ok := object[name]
	if !ok || len(value) == 0 || bytes.Equal(value, []byte("null")) {
		if required {
			return nil, fmt.Errorf("receipt is missing %s", name)
		}
		return nil, nil
	}
	return value, nil
}

func stringField(object map[string]json.RawMessage, name string, required bool) (string, error) {
	raw, err := rawField(object, name, required)
	if err != nil || raw == nil {
		return "", err
	}
	var value string
	if err := json.Unmarshal(raw, &value); err != nil || value == "" {
		return "", fmt.Errorf("receipt %s must be a nonempty string", name)
	}
	return value, nil
}

func logsField(raw json.RawMessage) ([]json.RawMessage, error) {
	if raw == nil {
		return []json.RawMessage{}, nil
	}
	var logs []json.RawMessage
	if err := json.Unmarshal(raw, &logs); err != nil || logs == nil {
		return nil, fmt.Errorf("frame receipt logs must be an array")
	}
	for _, log := range logs {
		if len(log) == 0 || log[0] != '{' {
			return nil, fmt.Errorf("frame receipt log must be an object")
		}
	}
	return logs, nil
}

func gasPair(raw json.RawMessage) (execution, state string, err error) {
	var values []json.RawMessage
	if err := json.Unmarshal(raw, &values); err == nil && len(values) == 2 {
		if err := json.Unmarshal(values[0], &execution); err != nil {
			return "", "", fmt.Errorf("frame execution gas must be a string")
		}
		if err := json.Unmarshal(values[1], &state); err != nil {
			return "", "", fmt.Errorf("frame state gas must be a string")
		}
	} else {
		var object map[string]json.RawMessage
		if err := json.Unmarshal(raw, &object); err != nil {
			return "", "", fmt.Errorf("frame gasUsed must be a two-item array or object")
		}
		for _, name := range []string{"execution", "executionGasUsed"} {
			if value, ok := object[name]; ok {
				_ = json.Unmarshal(value, &execution)
				break
			}
		}
		for _, name := range []string{"state", "stateGasUsed"} {
			if value, ok := object[name]; ok {
				_ = json.Unmarshal(value, &state)
				break
			}
		}
	}
	if _, err := validateRPCQuantity("frame execution gas", execution); err != nil {
		return "", "", err
	}
	if _, err := validateRPCQuantity("frame state gas", state); err != nil {
		return "", "", err
	}
	return strings.ToLower(execution), strings.ToLower(state), nil
}

func parseFrame(raw json.RawMessage, index int, role string) (FrameReceiptEvidence, error) {
	frame := FrameReceiptEvidence{Index: index, Role: role, Raw: bytes.Clone(raw)}
	var statusRaw, gasRaw, logsRaw json.RawMessage
	var values []json.RawMessage
	if err := json.Unmarshal(raw, &values); err == nil && len(values) == 3 {
		statusRaw, gasRaw, logsRaw = values[0], values[1], values[2]
	} else {
		var object map[string]json.RawMessage
		if err := json.Unmarshal(raw, &object); err != nil {
			return frame, fmt.Errorf("frame receipt %d must be an object or three-item array", index)
		}
		var err error
		if statusRaw, err = rawField(object, "status", true); err != nil {
			return frame, err
		}
		if gasRaw, err = rawField(object, "gasUsed", true); err != nil {
			return frame, err
		}
		logsRaw, err = rawField(object, "logs", true)
		if err != nil {
			return frame, err
		}
	}
	var status string
	if err := json.Unmarshal(statusRaw, &status); err != nil {
		return frame, fmt.Errorf("frame receipt %d status must be a string", index)
	}
	value, err := validateRPCQuantity("frame status", status)
	if err != nil || !value.IsUint64() || value.Uint64() > 2 {
		return frame, fmt.Errorf("frame receipt %d has invalid status", index)
	}
	frame.Status = fmt.Sprintf("0x%x", value.Uint64())
	switch value.Uint64() {
	case 0:
		frame.StatusMeaning = "failure"
	case 1:
		frame.StatusMeaning = "success"
	case 2:
		frame.StatusMeaning = "skipped-after-atomic-failure"
	}
	frame.ExecutionGasUsed, frame.StateGasUsed, err = gasPair(gasRaw)
	if err != nil {
		return frame, fmt.Errorf("frame receipt %d: %w", index, err)
	}
	frame.Logs, err = logsField(logsRaw)
	if err != nil {
		return frame, fmt.Errorf("frame receipt %d: %w", index, err)
	}
	return frame, nil
}

func frameRole(index int, plan *pqrecovery.PreparedPlan) string {
	if !plan.Action.Deployed {
		if index == 0 {
			return "deploy"
		}
		index--
	}
	if index == 0 {
		return "verify"
	}
	return fmt.Sprintf("transfer[%d]", index-1)
}

func parseReceipt(raw json.RawMessage, plan *pqrecovery.PreparedPlan) (*ReceiptEvidence, error) {
	var object map[string]json.RawMessage
	if err := json.Unmarshal(raw, &object); err != nil || object == nil {
		return nil, fmt.Errorf("transaction receipt must be an object")
	}
	receipt := &ReceiptEvidence{Raw: bytes.Clone(raw)}
	var err error
	if receipt.TransactionHash, err = stringField(object, "transactionHash", true); err != nil {
		return nil, err
	}
	if receipt.TransactionHash, err = validateHash("receipt transactionHash", receipt.TransactionHash); err != nil {
		return nil, err
	}
	if receipt.BlockHash, err = stringField(object, "blockHash", true); err != nil {
		return nil, err
	}
	if receipt.BlockHash, err = validateHash("receipt blockHash", receipt.BlockHash); err != nil {
		return nil, err
	}
	if receipt.BlockNumber, err = stringField(object, "blockNumber", true); err != nil {
		return nil, err
	}
	if _, err := validateRPCQuantity("receipt blockNumber", receipt.BlockNumber); err != nil {
		return nil, err
	}
	receipt.BlockNumber = strings.ToLower(receipt.BlockNumber)
	if receipt.Payer, err = stringField(object, "payer", true); err != nil {
		return nil, err
	}
	if receipt.Payer, err = validateAddress("receipt payer", receipt.Payer); err != nil {
		return nil, err
	}
	if receipt.GasUsed, err = stringField(object, "gasUsed", true); err != nil {
		return nil, err
	}
	if _, err := validateRPCQuantity("receipt gasUsed", receipt.GasUsed); err != nil {
		return nil, err
	}
	if receipt.EffectiveGasPrice, err = stringField(object, "effectiveGasPrice", true); err != nil {
		return nil, err
	}
	if _, err := validateRPCQuantity("receipt effectiveGasPrice", receipt.EffectiveGasPrice); err != nil {
		return nil, err
	}
	receipt.CumulativeGasUsed, err = stringField(object, "cumulativeGasUsed", false)
	if err != nil {
		return nil, err
	}
	if receipt.CumulativeGasUsed != "" {
		if _, err := validateRPCQuantity("receipt cumulativeGasUsed", receipt.CumulativeGasUsed); err != nil {
			return nil, err
		}
	}
	receipt.Type, err = stringField(object, "type", false)
	if err != nil {
		return nil, err
	}
	if receipt.Type != "" && strings.ToLower(receipt.Type) != "0x6" {
		return nil, fmt.Errorf("receipt type is not 0x6")
	}
	logsRaw, err := rawField(object, "logs", true)
	if err != nil {
		return nil, err
	}
	receipt.Logs, err = logsField(logsRaw)
	if err != nil {
		return nil, err
	}
	framesRaw, err := rawField(object, "frameReceipts", false)
	if err != nil {
		return nil, err
	}
	if framesRaw == nil {
		framesRaw, err = rawField(object, "frames", true)
		if err != nil {
			return nil, err
		}
	}
	var frames []json.RawMessage
	if err := json.Unmarshal(framesRaw, &frames); err != nil || frames == nil {
		return nil, fmt.Errorf("receipt frameReceipts must be an array")
	}
	for index, rawFrame := range frames {
		frame, err := parseFrame(rawFrame, index, frameRole(index, plan))
		if err != nil {
			return nil, err
		}
		receipt.Frames = append(receipt.Frames, frame)
	}
	return receipt, nil
}
