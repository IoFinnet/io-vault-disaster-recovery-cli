// Copyright (C) 2021 io finnet group, inc.
// SPDX-License-Identifier: AGPL-3.0-or-later
// Full license text available in LICENSE file in repository root.

package pqqualification

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/big"
	"sort"
	"strings"
	"time"

	"github.com/IoFinnet/io-vault-disaster-recovery-cli/internal/pqrecovery"
	"github.com/IoFinnet/io-vault-disaster-recovery-cli/internal/prawnsframe"
	"github.com/iofinnet/tss-lib/v4/tss/prawns/verifier"
)

const (
	DefaultReceiptTimeout = 2 * time.Minute
	DefaultPollInterval   = time.Second
)

// Inputs are persisted public artifacts only. No recovery shares, private keys,
// signer, journal, lease, or authority capability is accepted by this package.
type Inputs struct {
	Spec          []byte
	Plan          []byte
	Envelope      []byte
	CommittedHash []byte
}

// Options supplies the controlled RPC and bounded receipt polling behavior.
type Options struct {
	RPC            RPC
	ReceiptTimeout time.Duration
	PollInterval   time.Duration
	Now            func() time.Time
	Verify         func(publicKey, message, signature []byte) bool
}

type blockRPC struct {
	Number       string   `json:"number"`
	Hash         string   `json:"hash"`
	ParentHash   string   `json:"parentHash"`
	Transactions []string `json:"transactions"`
}

type blockHashSelector struct {
	BlockHash        string `json:"blockHash"`
	RequireCanonical bool   `json:"requireCanonical"`
}

type runner struct {
	ctx      context.Context
	opts     Options
	evidence *Evidence
	spec     Spec
	plan     *pqrecovery.PreparedPlan
}

// Qualify validates local committed artifacts and all pinned network identities
// before it makes the one eth_sendRawTransaction call.
func Qualify(ctx context.Context, in Inputs, opts Options) (evidence *Evidence, resultErr error) {
	if opts.Now == nil {
		opts.Now = time.Now
	}
	now := opts.Now().UTC()
	evidence = &Evidence{
		SchemaVersion: EvidenceVersion, Task: "PQ-E16-T06", Status: "preflight-refused",
		StartedAt: now, Harness: harnessEvidence(),
		Qualification: QualificationMatrix{EphemeralControlledClient: "pending", PersistentNetworkQ33: "pending"},
	}
	defer func() {
		evidence.CompletedAt = opts.Now().UTC()
		if resultErr != nil {
			evidence.Error = resultErr.Error()
		}
	}()
	if ctx == nil {
		return evidence, fmt.Errorf("nil context")
	}
	if err := ctx.Err(); err != nil {
		return evidence, err
	}
	if opts.RPC == nil {
		return evidence, fmt.Errorf("controlled RPC is required")
	}
	if opts.ReceiptTimeout == 0 {
		opts.ReceiptTimeout = DefaultReceiptTimeout
	}
	if opts.PollInterval == 0 {
		opts.PollInterval = DefaultPollInterval
	}
	if opts.ReceiptTimeout < time.Second || opts.ReceiptTimeout > 10*time.Minute {
		return evidence, fmt.Errorf("receipt timeout must be between 1s and 10m")
	}
	if opts.PollInterval < 10*time.Millisecond || opts.PollInterval > 10*time.Second {
		return evidence, fmt.Errorf("poll interval must be between 10ms and 10s")
	}
	if opts.Verify == nil {
		opts.Verify = verifier.Verify
	}

	spec, err := ParseSpec(in.Spec)
	if err != nil {
		return evidence, err
	}
	evidence.Scenario = spec.Scenario
	evidence.Network.Name = spec.Network
	evidence.Network.ClientRevision = spec.ClientRevision
	prepared, err := pqrecovery.ParsePlan(in.Plan)
	if err != nil {
		return evidence, err
	}
	r := &runner{ctx: ctx, opts: opts, evidence: evidence, spec: spec, plan: prepared}
	if err := r.validateLocal(in); err != nil {
		return evidence, err
	}
	if err := r.preflightNetwork(); err != nil {
		return evidence, err
	}
	if err := r.submitAndObserve(); err != nil {
		if evidence.Transaction.SubmissionAttempted && !evidence.Transaction.ReceiptObserved {
			evidence.Status = "submission-unknown"
		} else if evidence.Transaction.ReceiptObserved {
			evidence.Status = "failed"
		}
		return evidence, err
	}
	if failed := r.failedAssertions(); failed != 0 {
		evidence.Status = "failed"
		return evidence, fmt.Errorf("qualification failed %d acceptance assertion(s)", failed)
	}
	evidence.Status = "passed"
	evidence.Qualification.EphemeralControlledClient = "passed"
	return evidence, nil
}

func (r *runner) assertion(name string, passed bool, detail string) bool {
	r.evidence.Assertions = append(r.evidence.Assertions, Assertion{Name: name, Passed: passed, Detail: detail})
	return passed
}

func (r *runner) failedAssertions() int {
	failed := 0
	for _, assertion := range r.evidence.Assertions {
		if !assertion.Passed {
			failed++
		}
	}
	return failed
}

func addressHex(address prawnsframe.Address) string {
	return "0x" + hex.EncodeToString(address[:])
}

func hashHex(hash [32]byte) string { return "0x" + hex.EncodeToString(hash[:]) }

func parseCommittedHash(data []byte) (string, error) {
	if len(data) != 67 || data[0] != '0' || data[1] != 'x' || data[66] != '\n' {
		return "", fmt.Errorf("committed .txhash must have the exact T05 lowercase 0x-hash plus newline format")
	}
	text := string(data[:66])
	decoded, err := fixedHex("committed transaction hash", text, 32)
	if err != nil || text != strings.ToLower(text) || len(decoded) != 32 {
		return "", fmt.Errorf("committed .txhash must have the exact T05 lowercase 0x-hash plus newline format")
	}
	return text, nil
}

func (r *runner) validateLocal(in Inputs) error {
	action := r.plan.Action
	account := addressHex(r.plan.Sender)
	if len(action.Transfers) < 2 {
		return fmt.Errorf("qualification requires an atomic batch of at least two transfers")
	}
	if lowerHex(r.spec.Account) != account || lowerHex(r.spec.Verifier) != account {
		return fmt.Errorf("qualification account and verifier must equal the T05 recovered frame account")
	}
	if lowerHex(r.spec.ExpectedPayer) != account {
		return fmt.Errorf("T06 qualification requires the recovered frame account as expected payer")
	}
	chainID, _ := parseUint64Quantity("chainId", r.spec.ChainID)
	if chainID != action.ChainID {
		return fmt.Errorf("qualification chainId differs from the T05 committed plan")
	}
	if action.ApprovedDestination == r.plan.Sender {
		return fmt.Errorf("qualification source and destination must differ")
	}
	if r.spec.Scenario == ScenarioSuccess {
		hasNative, hasToken := false, false
		for _, transfer := range action.Transfers {
			hasNative = hasNative || transfer.Asset == pqrecovery.AssetNative
			hasToken = hasToken || transfer.Asset == pqrecovery.AssetQualifiedERC20
		}
		if !hasNative || !hasToken {
			return fmt.Errorf("success qualification requires both native and qualified ERC-20 transfers")
		}
	}

	committedHash, err := parseCommittedHash(in.CommittedHash)
	if err != nil {
		return err
	}
	signed, signature, err := prawnsframe.ValidateEnvelope(r.plan.Frame, in.Envelope)
	if err != nil {
		return fmt.Errorf("persisted envelope differs from the T05 committed plan: %w", err)
	}
	defer clear(signature)
	computedHash := hashHex(signed.Hash)
	signatureOK := r.opts.Verify(r.plan.PublicKey[:], r.plan.Frame.Digest[:], signature)
	r.evidence.Transaction = TransactionEvidence{
		Raw: "0x" + hex.EncodeToString(in.Envelope), ComputedHash: computedHash,
		CommittedHash: committedHash, PlanSigningHash: hashHex(r.plan.Frame.Digest),
		EnvelopeMatchesPlan: true, HashMatchesCommit: computedHash == committedHash,
		SignatureVerified: signatureOK,
	}
	if !r.assertion("t05-envelope-matches-plan", true, "raw type-0x06 bytes differ only by the validated T05 signature placeholder") ||
		!r.assertion("t05-export-hash-matches", computedHash == committedHash, "computed transaction hash equals the exact persisted .txhash value") ||
		!r.assertion("prawns-signature-verifies", signatureOK, "signature verifies over the T05 canonical signing hash") {
		return fmt.Errorf("persisted T05 export verification failed")
	}

	runtimeCode := prawnsframe.AccountRuntime(action.Implementation, r.plan.PublicKey)
	runtimeHash := prawnsframe.Keccak256(runtimeCode)
	if lowerHex(r.spec.AccountRuntimeCodeHash) != hashHex(runtimeHash) {
		return fmt.Errorf("accountRuntimeCodeHash differs from the runtime derived from the T05 plan")
	}
	return nil
}

func callResult[T any](ctx context.Context, rpc RPC, method string, params any) (T, error) {
	var out T
	if err := rpc.Call(ctx, method, params, &out); err != nil {
		return out, err
	}
	return out, nil
}

func validateHash(name, value string) (string, error) {
	if _, err := fixedHex(name, value, 32); err != nil {
		return "", err
	}
	return lowerHex(value), nil
}

func validateAddress(name, value string) (string, error) {
	if _, err := fixedHex(name, value, 20); err != nil {
		return "", err
	}
	return lowerHex(value), nil
}

func validateRPCQuantity(name, value string) (*big.Int, error) {
	if !strings.HasPrefix(value, "0x") {
		return nil, fmt.Errorf("RPC %s is not a hex quantity", name)
	}
	return parseQuantity(name, value)
}

func validateBlock(block blockRPC) (blockRPC, error) {
	number, err := validateRPCQuantity("block number", block.Number)
	if err != nil {
		return block, err
	}
	block.Number = "0x" + number.Text(16)
	block.Hash, err = validateHash("block hash", block.Hash)
	if err != nil {
		return block, err
	}
	block.ParentHash, err = validateHash("block parentHash", block.ParentHash)
	if err != nil {
		return block, err
	}
	for i, transaction := range block.Transactions {
		block.Transactions[i], err = validateHash("block transaction hash", transaction)
		if err != nil {
			return block, err
		}
	}
	return block, nil
}

func (r *runner) blockByNumber(number string) (blockRPC, error) {
	requested, err := validateRPCQuantity("requested block number", number)
	if err != nil {
		return blockRPC{}, err
	}
	canonical := "0x" + requested.Text(16)
	block, err := callResult[blockRPC](r.ctx, r.opts.RPC, "eth_getBlockByNumber", []any{canonical, false})
	if err != nil {
		return block, err
	}
	block, err = validateBlock(block)
	if err != nil {
		return block, err
	}
	if block.Number != canonical {
		return block, fmt.Errorf("eth_getBlockByNumber(%s) returned block number %s", canonical, block.Number)
	}
	return block, nil
}

func (r *runner) blockByHash(hash string) (blockRPC, error) {
	expected, err := validateHash("requested block hash", hash)
	if err != nil {
		return blockRPC{}, err
	}
	block, err := callResult[blockRPC](r.ctx, r.opts.RPC, "eth_getBlockByHash", []any{expected, false})
	if err != nil {
		return block, err
	}
	block, err = validateBlock(block)
	if err != nil {
		return block, err
	}
	if block.Hash != expected {
		return block, fmt.Errorf("eth_getBlockByHash(%s) returned block hash %s", expected, block.Hash)
	}
	return block, nil
}

func stateBlockSelector(hash string) blockHashSelector {
	return blockHashSelector{BlockHash: lowerHex(hash), RequireCanonical: true}
}

func sameTransactions(left, right []string) bool {
	if len(left) != len(right) {
		return false
	}
	for i := range left {
		if left[i] != right[i] {
			return false
		}
	}
	return true
}

func decodeCode(value string) ([]byte, error) {
	if !strings.HasPrefix(value, "0x") || len(value)%2 != 0 {
		return nil, fmt.Errorf("RPC code must be even-length 0x hex")
	}
	code, err := hex.DecodeString(value[2:])
	if err != nil {
		return nil, fmt.Errorf("RPC code is not hexadecimal")
	}
	return code, nil
}

func (r *runner) codeIdentity(address, expectedHash, blockHash string, exact []byte) (CodeIdentity, error) {
	value, err := callResult[string](r.ctx, r.opts.RPC, "eth_getCode", []any{address, stateBlockSelector(blockHash)})
	if err != nil {
		return CodeIdentity{}, err
	}
	code, err := decodeCode(value)
	if err != nil {
		return CodeIdentity{}, err
	}
	hash := prawnsframe.Keccak256(code)
	identity := CodeIdentity{Address: address, CodeBytes: len(code), CodeHash: hashHex(hash), ExpectedCodeHash: lowerHex(expectedHash)}
	if exact != nil {
		matches := bytes.Equal(code, exact)
		identity.ExactRuntime = &matches
	}
	return identity, nil
}

func (r *runner) preflightNetwork() error {
	clientVersion, err := callResult[string](r.ctx, r.opts.RPC, "web3_clientVersion", []any{})
	if err != nil {
		return err
	}
	networkID, err := callResult[string](r.ctx, r.opts.RPC, "net_version", []any{})
	if err != nil {
		return err
	}
	chainID, err := callResult[string](r.ctx, r.opts.RPC, "eth_chainId", []any{})
	if err != nil {
		return err
	}
	chainNumber, err := validateRPCQuantity("chainId", chainID)
	if err != nil {
		return err
	}
	genesis, err := r.blockByNumber("0x0")
	if err != nil {
		return err
	}
	selectedNumber, _ := canonicalBlockNumber(r.spec.SelectedBlockNumber)
	selected, err := r.blockByNumber(selectedNumber)
	if err != nil {
		return err
	}
	selectedByHash, err := r.blockByHash(selected.Hash)
	if err != nil {
		return err
	}
	r.evidence.Network.ClientVersion = clientVersion
	r.evidence.Network.NetworkID = networkID
	r.evidence.Network.ChainID = "0x" + chainNumber.Text(16)
	r.evidence.Network.GenesisHash = genesis.Hash
	r.evidence.Network.SelectedBlockNumber = selected.Number
	r.evidence.Network.SelectedBlockHash = selected.Hash

	expectedChainID, _ := parseQuantity("chainId", r.spec.ChainID)
	checks := []struct {
		name, actual, expected string
	}{
		{"client-version", clientVersion, r.spec.ClientVersion},
		{"client-revision", r.spec.ClientRevision, r.spec.ClientRevision},
		{"chain-id", chainNumber.String(), expectedChainID.String()},
		{"genesis-hash", genesis.Hash, lowerHex(r.spec.GenesisHash)},
		{"selected-block-number", strings.ToLower(selected.Number), selectedNumber},
		{"selected-block-hash", selected.Hash, lowerHex(r.spec.SelectedBlockHash)},
	}
	for _, check := range checks {
		passed := check.actual == check.expected
		if check.name == "client-revision" {
			passed = strings.Contains(clientVersion, r.spec.ClientRevision)
		}
		if !r.assertion("preflight-"+check.name, passed, fmt.Sprintf("expected %s; got %s", check.expected, check.actual)) {
			return fmt.Errorf("preflight %s mismatch; transaction was not submitted", check.name)
		}
	}
	selectedViewsMatch := selectedByHash.Number == selected.Number &&
		selectedByHash.ParentHash == selected.ParentHash &&
		sameTransactions(selectedByHash.Transactions, selected.Transactions)
	if !r.assertion("preflight-selected-block-hash-view", selectedViewsMatch, fmt.Sprintf("number view %s/%s; hash view %s/%s", selected.Number, selected.Hash, selectedByHash.Number, selectedByHash.Hash)) {
		return fmt.Errorf("selected block number and hash views disagree; transaction was not submitted")
	}

	action := r.plan.Action
	factoryAddress := addressHex(action.Factory)
	implementationAddress := addressHex(action.Implementation)
	accountAddress := addressHex(r.plan.Sender)
	runtimeCode := prawnsframe.AccountRuntime(action.Implementation, r.plan.PublicKey)
	r.evidence.Contracts.Verifier = accountAddress
	r.evidence.Contracts.Account = accountAddress
	r.evidence.Contracts.ExpectedPayer = lowerHex(r.spec.ExpectedPayer)
	factory, err := r.codeIdentity(factoryAddress, r.spec.FactoryCodeHash, selected.Hash, nil)
	if err != nil {
		return err
	}
	implementation, err := r.codeIdentity(implementationAddress, r.spec.ImplementationCodeHash, selected.Hash, nil)
	if err != nil {
		return err
	}
	accountExact := runtimeCode
	if !action.Deployed {
		accountExact = []byte{}
	}
	account, err := r.codeIdentity(accountAddress, r.spec.AccountRuntimeCodeHash, selected.Hash, accountExact)
	if err != nil {
		return err
	}
	r.evidence.Contracts.Factory = factory
	r.evidence.Contracts.Implementation = implementation
	r.evidence.Contracts.AccountBefore = account
	for _, codeCheck := range []struct {
		name     string
		identity CodeIdentity
	}{
		{"factory-code-hash", factory}, {"implementation-code-hash", implementation},
	} {
		passed := codeCheck.identity.CodeBytes > 0 && codeCheck.identity.CodeHash == codeCheck.identity.ExpectedCodeHash
		if !r.assertion("preflight-"+codeCheck.name, passed, fmt.Sprintf("expected nonempty code hash %s; got %s (%d bytes)", codeCheck.identity.ExpectedCodeHash, codeCheck.identity.CodeHash, codeCheck.identity.CodeBytes)) {
			return fmt.Errorf("preflight %s mismatch; transaction was not submitted", codeCheck.name)
		}
	}
	accountOK := account.ExactRuntime != nil && *account.ExactRuntime
	accountDetail := "account runtime exactly matches the runtime derived from the T05 plan"
	if !action.Deployed {
		accountDetail = "undeployed T05 account has empty code at the selected block"
	}
	if !r.assertion("preflight-account-runtime", accountOK, accountDetail) {
		return fmt.Errorf("preflight account runtime mismatch; transaction was not submitted")
	}

	before, err := r.balanceSnapshot(selectedNumber, selected.Hash)
	if err != nil {
		return err
	}
	r.evidence.Balances.Before = before

	// Detect a selected-block reorg after all state reads but before submission.
	rechecked, err := r.blockByNumber(selectedNumber)
	if err != nil {
		return err
	}
	selectedStable := rechecked.Hash == selected.Hash && rechecked.ParentHash == selected.ParentHash &&
		sameTransactions(rechecked.Transactions, selected.Transactions)
	if !r.assertion("preflight-selected-block-stable", selectedStable, fmt.Sprintf("expected %s; got %s", selected.Hash, rechecked.Hash)) {
		return fmt.Errorf("selected block changed during preflight; transaction was not submitted")
	}
	return nil
}

func balanceOfData(owner string) string {
	return "0x70a08231000000000000000000000000" + strings.TrimPrefix(owner, "0x")
}

func (r *runner) balanceSnapshot(blockNumber, blockHash string) (*BalanceSnapshot, error) {
	source := addressHex(r.plan.Sender)
	destination := addressHex(r.plan.Action.ApprovedDestination)
	addresses := []string{source, destination}
	sort.Strings(addresses)
	snapshot := &BalanceSnapshot{BlockNumber: blockNumber, BlockHash: blockHash}
	selector := stateBlockSelector(blockHash)
	for _, address := range addresses {
		quantity, err := callResult[string](r.ctx, r.opts.RPC, "eth_getBalance", []any{address, selector})
		if err != nil {
			return nil, err
		}
		value, err := validateRPCQuantity("native balance", quantity)
		if err != nil {
			return nil, err
		}
		snapshot.Native = append(snapshot.Native, AddressBalance{Address: address, Amount: value.String()})
	}
	tokens := make(map[string]bool)
	for _, transfer := range r.plan.Action.Transfers {
		if transfer.Asset == pqrecovery.AssetQualifiedERC20 {
			tokens[addressHex(transfer.Token)] = true
		}
	}
	tokenAddresses := make([]string, 0, len(tokens))
	for token := range tokens {
		tokenAddresses = append(tokenAddresses, token)
	}
	sort.Strings(tokenAddresses)
	for _, token := range tokenAddresses {
		for _, owner := range addresses {
			result, err := callResult[string](r.ctx, r.opts.RPC, "eth_call", []any{map[string]string{"to": token, "data": balanceOfData(owner)}, selector})
			if err != nil {
				return nil, err
			}
			word, err := fixedHex("ERC-20 balanceOf result", result, 32)
			if err != nil {
				return nil, err
			}
			snapshot.Tokens = append(snapshot.Tokens, TokenBalance{Token: token, Owner: owner, Amount: new(big.Int).SetBytes(word).String()})
		}
	}
	return snapshot, nil
}

func checkedTotalFee(gasUsed, effectiveGasPrice *big.Int) (*big.Int, bool) {
	totalFee := new(big.Int).Mul(gasUsed, effectiveGasPrice)
	return totalFee, totalFee.BitLen() <= 256
}

func (r *runner) submitAndObserve() error {
	r.evidence.Transaction.SubmissionAttempted = true
	returnedHash, err := callResult[string](r.ctx, r.opts.RPC, "eth_sendRawTransaction", []any{r.evidence.Transaction.Raw})
	if err != nil {
		return err
	}
	returnedHash, err = validateHash("eth_sendRawTransaction hash", returnedHash)
	if err != nil {
		return err
	}
	r.evidence.Transaction.RPCTransactionHash = returnedHash
	if !r.assertion("rpc-returned-committed-hash", returnedHash == r.evidence.Transaction.ComputedHash, fmt.Sprintf("expected %s; got %s", r.evidence.Transaction.ComputedHash, returnedHash)) {
		return fmt.Errorf("RPC returned a transaction hash different from the committed T05 export")
	}
	receiptRaw, err := r.waitForReceipt(returnedHash)
	if err != nil {
		return err
	}
	receipt, err := parseReceipt(receiptRaw, r.plan)
	if err != nil {
		return err
	}
	r.evidence.Receipt = receipt
	r.evidence.Transaction.ReceiptObserved = true
	if !r.assertion("receipt-transaction-hash", receipt.TransactionHash == returnedHash, fmt.Sprintf("expected %s; got %s", returnedHash, receipt.TransactionHash)) {
		return fmt.Errorf("receipt transaction hash mismatch")
	}
	if !r.assertion("receipt-payer", receipt.Payer == lowerHex(r.spec.ExpectedPayer), fmt.Sprintf("expected %s; got %s", lowerHex(r.spec.ExpectedPayer), receipt.Payer)) {
		return fmt.Errorf("receipt payer mismatch")
	}
	gasUsed, err := validateRPCQuantity("receipt gasUsed", receipt.GasUsed)
	if err != nil {
		return err
	}
	effectiveGasPrice, err := validateRPCQuantity("receipt effectiveGasPrice", receipt.EffectiveGasPrice)
	if err != nil {
		return err
	}
	totalFee, feeFitsUint256 := checkedTotalFee(gasUsed, effectiveGasPrice)
	feeDetail := fmt.Sprintf("gasUsed %s * effectiveGasPrice %s = %s", gasUsed, effectiveGasPrice, totalFee)
	if !r.assertion("receipt-total-fee-does-not-overflow", feeFitsUint256, feeDetail) {
		return fmt.Errorf("receipt total fee multiplication overflows uint256")
	}
	withinSignedBudget := r.plan.Action.MaxFee != nil && totalFee.Cmp(r.plan.Action.MaxFee) <= 0
	budgetDetail := fmt.Sprintf("signed max_fee budget %s; receipt total fee %s", r.plan.Action.MaxFee, totalFee)
	if !r.assertion("receipt-total-fee-within-signed-budget", withinSignedBudget, budgetDetail) {
		return fmt.Errorf("receipt total fee exceeds the signed max_fee budget")
	}

	blockByHash, err := r.blockByHash(receipt.BlockHash)
	if err != nil {
		return err
	}
	if !r.assertion("receipt-block-hash-number", blockByHash.Number == receipt.BlockNumber, fmt.Sprintf("receipt number %s; block-by-hash number %s", receipt.BlockNumber, blockByHash.Number)) {
		return fmt.Errorf("receipt block hash resolves to a different block number")
	}
	canonicalBlock, err := r.blockByNumber(receipt.BlockNumber)
	if err != nil {
		return err
	}
	blockViewsMatch := canonicalBlock.Hash == blockByHash.Hash && canonicalBlock.ParentHash == blockByHash.ParentHash &&
		sameTransactions(canonicalBlock.Transactions, blockByHash.Transactions)
	if !r.assertion("receipt-canonical-block", blockViewsMatch, fmt.Sprintf("expected %s; got %s", receipt.BlockHash, canonicalBlock.Hash)) {
		return fmt.Errorf("receipt block is not canonical or its number/hash views disagree")
	}
	selectedNumber, _ := validateRPCQuantity("selected block number", r.evidence.Network.SelectedBlockNumber)
	receiptNumber, err := validateRPCQuantity("receipt block number", receipt.BlockNumber)
	if err != nil {
		return err
	}
	expectedReceiptNumber := new(big.Int).Add(selectedNumber, big.NewInt(1))
	if !r.assertion("receipt-direct-child-of-selected-block", receiptNumber.Cmp(expectedReceiptNumber) == 0 && canonicalBlock.ParentHash == r.evidence.Network.SelectedBlockHash, fmt.Sprintf("expected block %s with parent %s; got block %s with parent %s", "0x"+expectedReceiptNumber.Text(16), r.evidence.Network.SelectedBlockHash, receipt.BlockNumber, canonicalBlock.ParentHash)) {
		return fmt.Errorf("receipt block is not the direct child of the selected pre-state block")
	}
	isolatedBlock := len(canonicalBlock.Transactions) == 1 && canonicalBlock.Transactions[0] == returnedHash
	if !r.assertion("controlled-block-contains-only-qualified-transaction", isolatedBlock, fmt.Sprintf("observed %d transactions", len(canonicalBlock.Transactions))) {
		return fmt.Errorf("receipt block was not isolated to the qualified transaction")
	}
	r.evidence.Network.ReceiptBlockNumber = receipt.BlockNumber
	r.evidence.Network.ReceiptBlockHash = receipt.BlockHash
	r.evidence.Network.ReceiptParentHash = canonicalBlock.ParentHash
	r.evidence.Network.ReceiptTransactionCount = len(canonicalBlock.Transactions)
	after, err := r.balanceSnapshot(receipt.BlockNumber, receipt.BlockHash)
	if err != nil {
		return err
	}
	r.evidence.Balances.After = after
	runtimeCode := prawnsframe.AccountRuntime(r.plan.Action.Implementation, r.plan.PublicKey)
	accountAfter, err := r.codeIdentity(addressHex(r.plan.Sender), r.spec.AccountRuntimeCodeHash, receipt.BlockHash, runtimeCode)
	if err != nil {
		return err
	}
	r.evidence.Contracts.AccountAfter = &accountAfter
	r.assertion("post-account-runtime", accountAfter.ExactRuntime != nil && *accountAfter.ExactRuntime && accountAfter.CodeHash == lowerHex(r.spec.AccountRuntimeCodeHash), "post-state account runtime exactly matches the T05-derived runtime")
	stableBlock, err := r.blockByNumber(receipt.BlockNumber)
	if err != nil {
		return err
	}
	blockStable := stableBlock.Hash == canonicalBlock.Hash && stableBlock.ParentHash == canonicalBlock.ParentHash && len(stableBlock.Transactions) == 1 && stableBlock.Transactions[0] == returnedHash
	if !r.assertion("post-state-receipt-block-stable", blockStable, fmt.Sprintf("expected %s; got %s", canonicalBlock.Hash, stableBlock.Hash)) {
		return fmt.Errorf("receipt block changed during post-state reads")
	}

	if err := r.checkFrameSemantics(); err != nil {
		return err
	}
	return r.checkAccounting()
}

func (r *runner) waitForReceipt(hash string) (json.RawMessage, error) {
	ctx, cancel := context.WithTimeout(r.ctx, r.opts.ReceiptTimeout)
	defer cancel()
	for {
		var raw json.RawMessage
		if err := r.opts.RPC.Call(ctx, "eth_getTransactionReceipt", []any{hash}, &raw); err != nil {
			return nil, err
		}
		if len(raw) != 0 && string(raw) != "null" {
			return bytes.Clone(raw), nil
		}
		timer := time.NewTimer(r.opts.PollInterval)
		select {
		case <-ctx.Done():
			timer.Stop()
			return nil, fmt.Errorf("receipt not observed before timeout: %w", ctx.Err())
		case <-timer.C:
		}
	}
}

func (r *runner) checkFrameSemantics() error {
	frames := r.evidence.Receipt.Frames
	callStart := 1
	if !r.plan.Action.Deployed {
		callStart = 2
	}
	if len(frames) != callStart+len(r.plan.Action.Transfers) {
		r.assertion("frame-count", false, fmt.Sprintf("expected %d; got %d", callStart+len(r.plan.Action.Transfers), len(frames)))
		return nil
	}
	r.assertion("frame-count", true, fmt.Sprintf("observed %d frame receipts", len(frames)))
	prefixOK := true
	for i := 0; i < callStart; i++ {
		prefixOK = prefixOK && frames[i].Status == "0x1"
	}
	r.assertion("validation-prefix-succeeded", prefixOK, "deployment (when present) and verifier frames succeeded")

	callFrames := frames[callStart:]
	statusesOK, logsOK, stateGasOK := true, true, true
	switch r.spec.Scenario {
	case ScenarioSuccess:
		for _, frame := range callFrames {
			statusesOK = statusesOK && frame.Status == "0x1"
		}
		r.assertion("atomic-success-frame-statuses", statusesOK, "every SENDER transfer frame succeeded")
	case ScenarioLastTransferReverts:
		for i, frame := range callFrames {
			want := "0x1"
			if i == len(callFrames)-1 {
				want = "0x0"
			}
			statusesOK = statusesOK && frame.Status == want
			logsOK = logsOK && len(frame.Logs) == 0
			stateGasOK = stateGasOK && frame.StateGasUsed == "0x0"
		}
		r.assertion("atomic-last-failure-frame-statuses", statusesOK, "earlier executed frames retain success status and the last frame reports failure")
		r.assertion("atomic-last-failure-logs-rolled-back", logsOK && len(r.evidence.Receipt.Logs) == 0, "all SENDER-frame and transaction logs are empty after group rollback")
		r.assertion("atomic-last-failure-state-gas-rolled-back", stateGasOK, "every rolled-back SENDER frame reports zero stateGasUsed")
	case ScenarioFirstTransferReverts:
		for i, frame := range callFrames {
			want := "0x2"
			if i == 0 {
				want = "0x0"
			}
			statusesOK = statusesOK && frame.Status == want
			logsOK = logsOK && len(frame.Logs) == 0
			stateGasOK = stateGasOK && frame.StateGasUsed == "0x0"
		}
		r.assertion("atomic-first-failure-skips-later", statusesOK, "the first SENDER frame failed and every later group member is skipped")
		r.assertion("atomic-first-failure-logs-empty", logsOK && len(r.evidence.Receipt.Logs) == 0, "failed/skipped SENDER frames and the transaction contain no logs")
		r.assertion("atomic-first-failure-state-gas-zero", stateGasOK, "the rolled-back failure and every skipped SENDER frame report zero stateGasUsed")
	}
	return nil
}

func nativeBalance(snapshot *BalanceSnapshot, address string) (*big.Int, bool) {
	for _, balance := range snapshot.Native {
		if balance.Address == address {
			value, ok := new(big.Int).SetString(balance.Amount, 10)
			return value, ok
		}
	}
	return nil, false
}

func tokenBalance(snapshot *BalanceSnapshot, token, owner string) (*big.Int, bool) {
	for _, balance := range snapshot.Tokens {
		if balance.Token == token && balance.Owner == owner {
			value, ok := new(big.Int).SetString(balance.Amount, 10)
			return value, ok
		}
	}
	return nil, false
}

func delta(before, after *big.Int) *big.Int { return new(big.Int).Sub(after, before) }

func (r *runner) checkAccounting() error {
	before, after := r.evidence.Balances.Before, r.evidence.Balances.After
	receipt := r.evidence.Receipt
	gasUsed, err := validateRPCQuantity("receipt gasUsed", receipt.GasUsed)
	if err != nil {
		return err
	}
	gasPrice, err := validateRPCQuantity("receipt effectiveGasPrice", receipt.EffectiveGasPrice)
	if err != nil {
		return err
	}
	fee, feeFitsUint256 := checkedTotalFee(gasUsed, gasPrice)
	if !feeFitsUint256 {
		return fmt.Errorf("receipt total fee multiplication overflows uint256")
	}
	source := addressHex(r.plan.Sender)
	destination := addressHex(r.plan.Action.ApprovedDestination)
	sourceBefore, ok1 := nativeBalance(before, source)
	sourceAfter, ok2 := nativeBalance(after, source)
	destinationBefore, ok3 := nativeBalance(before, destination)
	destinationAfter, ok4 := nativeBalance(after, destination)
	if !ok1 || !ok2 || !ok3 || !ok4 {
		return fmt.Errorf("native balance evidence is incomplete")
	}
	payerDecrease := new(big.Int).Sub(sourceBefore, sourceAfter)
	r.evidence.Fee = &FeeEvidence{
		Payer: source, GasUsed: receipt.GasUsed, EffectiveGasPrice: receipt.EffectiveGasPrice,
		Amount: fee.String(), PayerNativeBefore: sourceBefore.String(), PayerNativeAfter: sourceAfter.String(),
		PayerNativeDelta: payerDecrease.String(),
	}

	nativeAmount := new(big.Int)
	tokenAmounts := make(map[string]*big.Int)
	for _, transfer := range r.plan.Action.Transfers {
		switch transfer.Asset {
		case pqrecovery.AssetNative:
			nativeAmount.Add(nativeAmount, transfer.Amount)
		case pqrecovery.AssetQualifiedERC20:
			token := addressHex(transfer.Token)
			if tokenAmounts[token] == nil {
				tokenAmounts[token] = new(big.Int)
			}
			tokenAmounts[token].Add(tokenAmounts[token], transfer.Amount)
		}
	}
	success := r.spec.Scenario == ScenarioSuccess
	expectedNative := new(big.Int)
	if success {
		expectedNative.Set(nativeAmount)
	}
	destinationDelta := delta(destinationBefore, destinationAfter)
	r.assertion("native-destination-transfer-delta", destinationDelta.Cmp(expectedNative) == 0, fmt.Sprintf("expected %s; got %s", expectedNative, destinationDelta))
	expectedSourceDecrease := new(big.Int).Add(fee, expectedNative)
	r.assertion("native-source-transfer-plus-separate-fee", payerDecrease.Cmp(expectedSourceDecrease) == 0, fmt.Sprintf("transfer %s + fee %s = expected decrease %s; got %s", expectedNative, fee, expectedSourceDecrease, payerDecrease))
	r.assertion("payer-fee-accounted", new(big.Int).Sub(payerDecrease, expectedNative).Cmp(fee) == 0, fmt.Sprintf("receipt fee is %s", fee))

	tokens := make([]string, 0, len(tokenAmounts))
	for token := range tokenAmounts {
		tokens = append(tokens, token)
	}
	sort.Strings(tokens)
	for _, token := range tokens {
		sourceTokenBefore, a := tokenBalance(before, token, source)
		sourceTokenAfter, b := tokenBalance(after, token, source)
		destinationTokenBefore, c := tokenBalance(before, token, destination)
		destinationTokenAfter, d := tokenBalance(after, token, destination)
		if !a || !b || !c || !d {
			return fmt.Errorf("token balance evidence is incomplete for %s", token)
		}
		expected := new(big.Int)
		if success {
			expected.Set(tokenAmounts[token])
		}
		sourceDecrease := new(big.Int).Sub(sourceTokenBefore, sourceTokenAfter)
		destinationIncrease := delta(destinationTokenBefore, destinationTokenAfter)
		r.assertion("token-source-delta:"+token, sourceDecrease.Cmp(expected) == 0, fmt.Sprintf("expected %s; got %s", expected, sourceDecrease))
		r.assertion("token-destination-delta:"+token, destinationIncrease.Cmp(expected) == 0, fmt.Sprintf("expected %s; got %s", expected, destinationIncrease))
	}
	if !success {
		r.assertion("failed-batch-zero-transfer-deltas", destinationDelta.Sign() == 0 && payerDecrease.Cmp(fee) == 0, "native transfer deltas are zero and only the payer fee remains")
	}
	return nil
}
