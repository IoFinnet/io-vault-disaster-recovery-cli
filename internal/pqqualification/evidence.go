// Copyright (C) 2021 io finnet group, inc.
// SPDX-License-Identifier: AGPL-3.0-or-later
// Full license text available in LICENSE file in repository root.

package pqqualification

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"runtime"
	"runtime/debug"
	"time"

	"github.com/IoFinnet/io-vault-disaster-recovery-cli/internal/pqrecovery"
)

const EvidenceVersion = 1

// Evidence is the complete machine-readable result of one qualification
// attempt. It is written even when preflight refuses submission.
type Evidence struct {
	SchemaVersion int                 `json:"schemaVersion"`
	Task          string              `json:"task"`
	Status        string              `json:"status"`
	Scenario      string              `json:"scenario"`
	StartedAt     time.Time           `json:"startedAt"`
	CompletedAt   time.Time           `json:"completedAt"`
	Error         string              `json:"error,omitempty"`
	Harness       HarnessEvidence     `json:"harness"`
	Network       NetworkEvidence     `json:"network"`
	Contracts     ContractsEvidence   `json:"contracts"`
	Transaction   TransactionEvidence `json:"transaction"`
	Balances      BalancesEvidence    `json:"balances"`
	Receipt       *ReceiptEvidence    `json:"receipt,omitempty"`
	Fee           *FeeEvidence        `json:"fee,omitempty"`
	Assertions    []Assertion         `json:"assertions"`
	Qualification QualificationMatrix `json:"qualification"`
}

type HarnessEvidence struct {
	GoVersion        string `json:"goVersion"`
	OS               string `json:"os"`
	Architecture     string `json:"architecture"`
	VCSRevision      string `json:"vcsRevision,omitempty"`
	VCSModified      bool   `json:"vcsModified,omitempty"`
	ExecutableSHA256 string `json:"executableSha256,omitempty"`
}

type NetworkEvidence struct {
	Name                    string `json:"name"`
	ClientVersion           string `json:"clientVersion,omitempty"`
	ClientRevision          string `json:"clientRevision,omitempty"`
	NetworkID               string `json:"networkId,omitempty"`
	ChainID                 string `json:"chainId,omitempty"`
	GenesisHash             string `json:"genesisHash,omitempty"`
	SelectedBlockNumber     string `json:"selectedBlockNumber,omitempty"`
	SelectedBlockHash       string `json:"selectedBlockHash,omitempty"`
	ReceiptBlockNumber      string `json:"receiptBlockNumber,omitempty"`
	ReceiptBlockHash        string `json:"receiptBlockHash,omitempty"`
	ReceiptParentHash       string `json:"receiptParentHash,omitempty"`
	ReceiptTransactionCount int    `json:"receiptTransactionCount,omitempty"`
}

type CodeIdentity struct {
	Address          string `json:"address"`
	CodeBytes        int    `json:"codeBytes"`
	CodeHash         string `json:"codeHash"`
	ExpectedCodeHash string `json:"expectedCodeHash"`
	ExactRuntime     *bool  `json:"exactRuntime,omitempty"`
}

type ContractsEvidence struct {
	Verifier       string        `json:"verifier"`
	Account        string        `json:"account"`
	ExpectedPayer  string        `json:"expectedPayer"`
	Factory        CodeIdentity  `json:"factory"`
	Implementation CodeIdentity  `json:"implementation"`
	AccountBefore  CodeIdentity  `json:"accountBefore"`
	AccountAfter   *CodeIdentity `json:"accountAfter,omitempty"`
}

type TransactionEvidence struct {
	Raw                 string `json:"raw"`
	ComputedHash        string `json:"computedHash"`
	CommittedHash       string `json:"committedHash"`
	PlanSigningHash     string `json:"planSigningHash"`
	EnvelopeMatchesPlan bool   `json:"envelopeMatchesPlan"`
	HashMatchesCommit   bool   `json:"hashMatchesCommit"`
	SignatureVerified   bool   `json:"signatureVerified"`
	SubmissionAttempted bool   `json:"submissionAttempted"`
	RPCTransactionHash  string `json:"rpcTransactionHash,omitempty"`
	ReceiptObserved     bool   `json:"receiptObserved"`
}

type AddressBalance struct {
	Address string `json:"address"`
	Amount  string `json:"amount"`
}

type TokenBalance struct {
	Token  string `json:"token"`
	Owner  string `json:"owner"`
	Amount string `json:"amount"`
}

type BalanceSnapshot struct {
	BlockNumber string           `json:"blockNumber"`
	BlockHash   string           `json:"blockHash"`
	Native      []AddressBalance `json:"native"`
	Tokens      []TokenBalance   `json:"tokens"`
}

type BalancesEvidence struct {
	Before *BalanceSnapshot `json:"before,omitempty"`
	After  *BalanceSnapshot `json:"after,omitempty"`
}

type FrameReceiptEvidence struct {
	Index            int               `json:"index"`
	Role             string            `json:"role"`
	Status           string            `json:"status"`
	StatusMeaning    string            `json:"statusMeaning"`
	ExecutionGasUsed string            `json:"executionGasUsed"`
	StateGasUsed     string            `json:"stateGasUsed"`
	Logs             []json.RawMessage `json:"logs"`
	Raw              json.RawMessage   `json:"raw"`
}

type ReceiptEvidence struct {
	TransactionHash   string                 `json:"transactionHash"`
	BlockHash         string                 `json:"blockHash"`
	BlockNumber       string                 `json:"blockNumber"`
	Payer             string                 `json:"payer"`
	GasUsed           string                 `json:"gasUsed"`
	EffectiveGasPrice string                 `json:"effectiveGasPrice"`
	CumulativeGasUsed string                 `json:"cumulativeGasUsed,omitempty"`
	Type              string                 `json:"type,omitempty"`
	Logs              []json.RawMessage      `json:"logs"`
	Frames            []FrameReceiptEvidence `json:"frames"`
	Raw               json.RawMessage        `json:"raw"`
}

type FeeEvidence struct {
	Payer             string `json:"payer"`
	GasUsed           string `json:"gasUsed"`
	EffectiveGasPrice string `json:"effectiveGasPrice"`
	Amount            string `json:"amount"`
	PayerNativeBefore string `json:"payerNativeBefore"`
	PayerNativeAfter  string `json:"payerNativeAfter"`
	PayerNativeDelta  string `json:"payerNativeDelta"`
}

type Assertion struct {
	Name   string `json:"name"`
	Passed bool   `json:"passed"`
	Detail string `json:"detail,omitempty"`
}

type QualificationMatrix struct {
	EphemeralControlledClient string `json:"ephemeralControlledClient"`
	PersistentNetworkQ33      string `json:"persistentNetworkQ33"`
}

func harnessEvidence() HarnessEvidence {
	out := HarnessEvidence{GoVersion: runtime.Version(), OS: runtime.GOOS, Architecture: runtime.GOARCH}
	if info, ok := debug.ReadBuildInfo(); ok {
		for _, setting := range info.Settings {
			switch setting.Key {
			case "vcs.revision":
				out.VCSRevision = setting.Value
			case "vcs.modified":
				out.VCSModified = setting.Value == "true"
			}
		}
	}
	if executable, err := os.Executable(); err == nil {
		if file, err := os.Open(executable); err == nil {
			h := sha256.New()
			if _, err := io.Copy(h, file); err == nil {
				out.ExecutableSHA256 = "0x" + hex.EncodeToString(h.Sum(nil))
			}
			_ = file.Close()
		}
	}
	return out
}

func encodeEvidence(evidence *Evidence) ([]byte, error) {
	if evidence == nil {
		return nil, fmt.Errorf("evidence value is required")
	}
	var data bytes.Buffer
	enc := json.NewEncoder(&data)
	enc.SetIndent("", "  ")
	enc.SetEscapeHTML(false)
	if err := enc.Encode(evidence); err != nil {
		return nil, err
	}
	return data.Bytes(), nil
}

// WriteEvidence crash-safely creates a new owner-only evidence file and
// refuses overwrite. The shared recovery helpers enforce Unix modes or a
// protected owner-only Windows DACL, sync the file, publish atomically, and
// sync the parent directory.
func WriteEvidence(path string, evidence *Evidence) error {
	if path == "" {
		return fmt.Errorf("evidence path is required")
	}
	data, err := encodeEvidence(evidence)
	if err != nil {
		return err
	}
	return pqrecovery.SecureWriteNew(path, data)
}

// ReplaceEvidence crash-safely finalizes an existing owner-only evidence file.
// Encoding and temporary-file durability complete before atomic replacement,
// so a failed finalization leaves the started evidence intact.
func ReplaceEvidence(path string, evidence *Evidence) error {
	if path == "" {
		return fmt.Errorf("evidence path is required")
	}
	data, err := encodeEvidence(evidence)
	if err != nil {
		return err
	}
	return pqrecovery.SecureReplace(path, data)
}
