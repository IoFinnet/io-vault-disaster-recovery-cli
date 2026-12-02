// Copyright (C) 2021 io finnet group, inc.
// SPDX-License-Identifier: AGPL-3.0-or-later
// Full license text available in LICENSE file in repository root.

package main

import (
	"context"
	"encoding/hex"
	"fmt"
	"io"
	"os"

	"github.com/IoFinnet/io-vault-disaster-recovery-cli/internal/pqrecovery"
	"github.com/IoFinnet/io-vault-disaster-recovery-cli/internal/recoverypipeline"
	"github.com/IoFinnet/io-vault-disaster-recovery-cli/internal/ui"
)

const maxPQControlFile = 1 << 20

type pqCLIOptions struct {
	VaultID              string
	RequestID            string
	PlanPath             string
	JournalPath          string
	ExportPath           string
	AuthorityCommand     string
	FirstUseEvidencePath string
	HandoverEvidencePath string
	PrivateKeysPEM       [][]byte
}

func readPQControlFile(path string, required bool) ([]byte, error) {
	if path == "" {
		if required {
			return nil, fmt.Errorf("required PQ mode file path is missing")
		}
		return nil, nil
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("PQ mode input %s must be a regular file", path)
	}
	data, err := io.ReadAll(io.LimitReader(file, maxPQControlFile+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxPQControlFile {
		return nil, fmt.Errorf("PQ mode input %s exceeds %d bytes", path, maxPQControlFile)
	}
	return data, nil
}

func runPQRecovery(inputs *recoverypipeline.InputSet, opts pqCLIOptions) error {
	if opts.VaultID == "" {
		return fmt.Errorf("offline PQ mode requires -vault-id")
	}
	if opts.JournalPath == "" {
		return fmt.Errorf("offline PQ mode requires -pq-journal")
	}
	if opts.ExportPath == "" {
		return fmt.Errorf("offline PQ mode requires -pq-export")
	}
	if opts.AuthorityCommand == "" {
		return pqrecovery.ErrAuthorityRequired
	}

	// Token semantics, approved destination, account, nonce, gas and fees are
	// rejected here before opening the authority or reserving an index.
	planJSON, err := readPQControlFile(opts.PlanPath, true)
	if err != nil {
		return fmt.Errorf("read PQ plan: %w", err)
	}
	prepared, err := pqrecovery.ParsePlan(planJSON)
	if err != nil {
		return err
	}
	firstUse, err := readPQControlFile(opts.FirstUseEvidencePath, false)
	if err != nil {
		return fmt.Errorf("read first-use evidence: %w", err)
	}
	defer clear(firstUse)
	handover, err := readPQControlFile(opts.HandoverEvidencePath, false)
	if err != nil {
		return fmt.Errorf("read handover evidence: %w", err)
	}
	defer clear(handover)

	set, err := recoverypipeline.LoadPRAWNS(inputs, recoverypipeline.PRAWNSOptions{
		VaultID: opts.VaultID, RequestIDOverride: opts.RequestID, PrivateKeysPEM: opts.PrivateKeysPEM,
	})
	if err != nil {
		return err
	}
	defer set.Zero()
	material, err := pqrecovery.NewMaterial(set)
	if err != nil {
		return err
	}
	out, err := pqrecovery.Run(context.Background(), material, prepared, pqrecovery.Options{
		JournalPath: opts.JournalPath, ExportPath: opts.ExportPath,
		Authority:        pqrecovery.CommandAuthority{Path: opts.AuthorityCommand},
		FirstUseEvidence: firstUse, HandoverEvidence: handover,
	})
	if err != nil {
		return err
	}

	mode := "signed"
	if out.Reexported {
		mode = "re-exported without a signer call"
	}
	fmt.Println(ui.SuccessBox())
	fmt.Println(ui.PlainTextf("PQ frame account: 0x%s", hex.EncodeToString(out.Sender[:])))
	fmt.Println(ui.PlainTextf("Canonical signing hash M: 0x%s", hex.EncodeToString(out.SigningHash[:])))
	fmt.Println(ui.PlainTextf("Recovery index: %d", out.Index))
	fmt.Println(ui.PlainTextf("Transaction hash: 0x%s", hex.EncodeToString(out.TransactionHash[:])))
	fmt.Println(ui.PlainTextf("Envelope %s at: %s", mode, opts.ExportPath))
	return nil
}
