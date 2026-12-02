// Copyright (C) 2021 io finnet group, inc.
// SPDX-License-Identifier: AGPL-3.0-or-later
// Full license text available in LICENSE file in repository root.

// pqqualify is the network-connected qualification path for an already signed
// T05 PQ recovery envelope. It has no recovery signer or authority options.
package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"regexp"

	"github.com/IoFinnet/io-vault-disaster-recovery-cli/internal/pqqualification"
)

const (
	maxSpecFile     = 1 << 20
	maxPlanFile     = 1 << 20
	maxEnvelopeFile = 128 << 10
	maxHashFile     = 128
)

var envNamePattern = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

func readRegular(path string, limit int64) ([]byte, error) {
	if path == "" {
		return nil, fmt.Errorf("required input path is missing")
	}
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("input %s must be a regular file, not a link or device", path)
	}
	if info.Size() > limit {
		return nil, fmt.Errorf("input %s exceeds %d bytes", path, limit)
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("input %s exceeds %d bytes", path, limit)
	}
	return data, nil
}

func run(args []string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("pqqualify", flag.ContinueOnError)
	flags.SetOutput(stderr)
	rpcURL := flags.String("rpc-url", "", "Controlled devnet-0 JSON-RPC URL (credentials and query tokens are rejected).")
	allowHTTP := flags.Bool("allow-http", false, "Explicitly approve plaintext HTTP for an isolated controlled network.")
	authorizationEnv := flags.String("rpc-authorization-env", "", "Environment variable containing the exact Authorization header value.")
	specPath := flags.String("spec", "", "Pinned devnet-0 qualification specification JSON.")
	planPath := flags.String("plan", "", "Exact T05 approved plan JSON used to create the envelope.")
	envelopePath := flags.String("envelope", "", "Previously persisted signed type-0x06 envelope.")
	hashPath := flags.String("txhash", "", "T05 .txhash sidecar (defaults to <envelope>.txhash).")
	evidencePath := flags.String("evidence", "", "New owner-only machine-readable evidence output path.")
	rpcTimeout := flags.Duration("rpc-timeout", pqqualification.DefaultRPCTimeout, "Timeout for each RPC request (1s to 1m).")
	receiptTimeout := flags.Duration("receipt-timeout", pqqualification.DefaultReceiptTimeout, "Overall receipt wait timeout (1s to 10m).")
	pollInterval := flags.Duration("poll-interval", pqqualification.DefaultPollInterval, "Receipt polling interval (10ms to 10s).")
	if err := flags.Parse(args); err != nil {
		return 2
	}
	if flags.NArg() != 0 {
		fmt.Fprintln(stderr, "pqqualify accepts flags only")
		return 2
	}
	if *rpcURL == "" || *specPath == "" || *planPath == "" || *envelopePath == "" || *evidencePath == "" {
		fmt.Fprintln(stderr, "-rpc-url, -spec, -plan, -envelope, and -evidence are required")
		return 2
	}
	if *hashPath == "" {
		*hashPath = *envelopePath + ".txhash"
	}
	authorization := ""
	if *authorizationEnv != "" {
		if !envNamePattern.MatchString(*authorizationEnv) {
			fmt.Fprintln(stderr, "-rpc-authorization-env is not a valid environment variable name")
			return 2
		}
		var ok bool
		authorization, ok = os.LookupEnv(*authorizationEnv)
		if !ok || authorization == "" {
			fmt.Fprintln(stderr, "the RPC authorization environment variable is empty or unset")
			return 2
		}
	}

	specData, err := readRegular(*specPath, maxSpecFile)
	if err != nil {
		fmt.Fprintf(stderr, "read qualification spec: %v\n", err)
		return 1
	}
	planData, err := readRegular(*planPath, maxPlanFile)
	if err != nil {
		fmt.Fprintf(stderr, "read T05 plan: %v\n", err)
		return 1
	}
	envelope, err := readRegular(*envelopePath, maxEnvelopeFile)
	if err != nil {
		fmt.Fprintf(stderr, "read T05 envelope: %v\n", err)
		return 1
	}
	committedHash, err := readRegular(*hashPath, maxHashFile)
	if err != nil {
		fmt.Fprintf(stderr, "read T05 hash sidecar: %v\n", err)
		return 1
	}
	rpc, err := pqqualification.NewHTTPRPC(pqqualification.HTTPRPCOptions{
		Endpoint: *rpcURL, Authorization: authorization, AllowHTTP: *allowHTTP,
		Timeout: *rpcTimeout,
	})
	if err != nil {
		fmt.Fprintf(stderr, "configure controlled RPC: %v\n", err)
		return 1
	}
	if err := pqqualification.WriteEvidence(*evidencePath, &pqqualification.Evidence{
		SchemaVersion: pqqualification.EvidenceVersion, Task: "PQ-E16-T06", Status: "started",
		Qualification: pqqualification.QualificationMatrix{EphemeralControlledClient: "pending", PersistentNetworkQ33: "pending"},
	}); err != nil {
		fmt.Fprintf(stderr, "reserve qualification evidence: %v\n", err)
		return 1
	}
	ctx := context.Background()
	evidence, qualificationErr := pqqualification.Qualify(ctx, pqqualification.Inputs{
		Spec: specData, Plan: planData, Envelope: envelope, CommittedHash: committedHash,
	}, pqqualification.Options{
		RPC: rpc, ReceiptTimeout: *receiptTimeout, PollInterval: *pollInterval,
	})
	if err := pqqualification.ReplaceEvidence(*evidencePath, evidence); err != nil {
		fmt.Fprintf(stderr, "write qualification evidence: %v\n", err)
		return 1
	}
	fmt.Fprintf(stdout, "qualification evidence: %s\n", *evidencePath)
	fmt.Fprintf(stdout, "status: %s\n", evidence.Status)
	fmt.Fprintf(stdout, "transaction submission attempted: %t\n", evidence.Transaction.SubmissionAttempted)
	if qualificationErr != nil {
		fmt.Fprintf(stderr, "qualification: %v\n", qualificationErr)
		return 1
	}
	return 0
}

func main() { os.Exit(run(os.Args[1:], os.Stdout, os.Stderr)) }
