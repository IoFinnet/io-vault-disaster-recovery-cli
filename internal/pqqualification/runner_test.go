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
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/IoFinnet/io-vault-disaster-recovery-cli/internal/pqrecovery"
	"github.com/IoFinnet/io-vault-disaster-recovery-cli/internal/prawnsframe"
	"github.com/stretchr/testify/require"
)

const (
	testClientVersion  = "Nethermind/v9.9.9-devnet/linux-arm64/dotnet9.0/rev-deadbeef"
	testClientRevision = "rev-deadbeef"
	testChainID        = uint64(701563864)
	testSelectedBlock  = "0x10"
	testReceiptBlock   = "0x11"
)

func repeatedHex(value byte, size int) string {
	return "0x" + hex.EncodeToString(bytes.Repeat([]byte{value}, size))
}

func codeHex(code []byte) string { return "0x" + hex.EncodeToString(code) }

func quantity(value *big.Int) string {
	if value.Sign() == 0 {
		return "0x0"
	}
	return "0x" + value.Text(16)
}

func uintQuantity(value uint64) string { return quantity(new(big.Int).SetUint64(value)) }

type testArtifacts struct {
	inputs         Inputs
	spec           Spec
	plan           *pqrecovery.PreparedPlan
	raw            []byte
	hash           string
	source         string
	destination    string
	token          string
	factory        string
	implementation string
	factoryCode    []byte
	implCode       []byte
	runtimeCode    []byte
}

func newTestArtifacts(t *testing.T, scenario string) testArtifacts {
	return newTestArtifactsWithMaxFee(t, scenario, 200)
}

func newTestArtifactsWithMaxFee(t *testing.T, scenario string, maxFee uint64) testArtifacts {
	t.Helper()
	factory := repeatedHex(0x11, 20)
	implementation := repeatedHex(0x22, 20)
	publicKey := repeatedHex(0x33, 32)
	destination := repeatedHex(0x44, 20)
	token := repeatedHex(0x55, 20)
	var cfg prawnsframe.Config
	cfg.ChainID = testChainID
	copy(cfg.Factory[:], bytes.Repeat([]byte{0x11}, 20))
	copy(cfg.Implementation[:], bytes.Repeat([]byte{0x22}, 20))
	var key [32]byte
	copy(key[:], bytes.Repeat([]byte{0x33}, 32))
	sender := prawnsframe.AccountAddress(cfg, key)
	source := addressHex(sender)
	planObject := map[string]any{
		"chainId": uintQuantity(testChainID), "factory": factory, "implementation": implementation,
		"publicKey": publicKey, "recoveredFrameAccount": source, "nonce": "0x0", "deployed": true,
		"maxFeePerGas": uintQuantity(maxFee), "maxPriorityFeePerGas": "0x2", "approvedDestination": destination,
		"transfers": []any{
			map[string]any{"asset": "native", "destination": destination, "amount": "0xa", "gas": "0x5208"},
			map[string]any{"asset": "qualified-erc20", "token": token, "destination": destination, "amount": "0x7", "gas": "0x186a0", "tokenSemantics": "revert-on-failure"},
		},
	}
	planJSON, err := json.Marshal(planObject)
	require.NoError(t, err)
	plan, err := pqrecovery.ParsePlan(planJSON)
	require.NoError(t, err)
	signed, err := prawnsframe.Attach(plan.Frame, bytes.Repeat([]byte{0x66}, prawnsframe.SignatureSize))
	require.NoError(t, err)
	hash := hashHex(signed.Hash)
	factoryCode := []byte{0x60, 0x01}
	implCode := []byte{0x60, 0x02}
	runtimeCode := prawnsframe.AccountRuntime(cfg.Implementation, key)
	factoryHash := prawnsframe.Keccak256(factoryCode)
	implHash := prawnsframe.Keccak256(implCode)
	runtimeHash := prawnsframe.Keccak256(runtimeCode)
	spec := Spec{
		SchemaVersion: SpecVersion, Network: "devnet-0", Scenario: scenario,
		ChainID: uintQuantity(testChainID), GenesisHash: repeatedHex(0xa0, 32),
		SelectedBlockNumber: testSelectedBlock, SelectedBlockHash: repeatedHex(0xa1, 32),
		ClientVersion: testClientVersion, ClientRevision: testClientRevision,
		Verifier: source, Account: source, ExpectedPayer: source,
		FactoryCodeHash: hashHex(factoryHash), ImplementationCodeHash: hashHex(implHash),
		AccountRuntimeCodeHash: hashHex(runtimeHash),
	}
	specJSON, err := json.Marshal(spec)
	require.NoError(t, err)
	return testArtifacts{
		inputs: Inputs{Spec: specJSON, Plan: planJSON, Envelope: signed.Raw, CommittedHash: []byte(hash + "\n")},
		spec:   spec, plan: plan, raw: signed.Raw, hash: hash, source: source,
		destination: destination, token: token, factory: factory, implementation: implementation,
		factoryCode: factoryCode, implCode: implCode, runtimeCode: runtimeCode,
	}
}

type controlledRPC struct {
	t                      *testing.T
	artifacts              testArtifacts
	scenario               string
	server                 *httptest.Server
	mu                     sync.Mutex
	calls                  int
	submissions            int
	beforeNative           map[string]*big.Int
	afterNative            map[string]*big.Int
	beforeToken            map[string]*big.Int
	afterToken             map[string]*big.Int
	leakedFailureLog       bool
	gasUsed                string
	effectiveGasPrice      string
	rolledBackStateGas     string
	skippedStateGas        string
	selectedHashNumber     string
	receiptHashNumber      string
	reorgSelectedAfterRead bool
	selectedNumberCalls    int
}

func newControlledRPC(t *testing.T, artifacts testArtifacts, scenario string) *controlledRPC {
	t.Helper()
	fee := big.NewInt(200)
	beforeNative := map[string]*big.Int{artifacts.source: big.NewInt(1_000_000), artifacts.destination: big.NewInt(100)}
	afterNative := map[string]*big.Int{artifacts.source: new(big.Int).Sub(beforeNative[artifacts.source], fee), artifacts.destination: new(big.Int).Set(beforeNative[artifacts.destination])}
	beforeToken := map[string]*big.Int{artifacts.source: big.NewInt(500), artifacts.destination: big.NewInt(20)}
	afterToken := map[string]*big.Int{artifacts.source: new(big.Int).Set(beforeToken[artifacts.source]), artifacts.destination: new(big.Int).Set(beforeToken[artifacts.destination])}
	if scenario == ScenarioSuccess {
		afterNative[artifacts.source].Sub(afterNative[artifacts.source], big.NewInt(10))
		afterNative[artifacts.destination].Add(afterNative[artifacts.destination], big.NewInt(10))
		afterToken[artifacts.source].Sub(afterToken[artifacts.source], big.NewInt(7))
		afterToken[artifacts.destination].Add(afterToken[artifacts.destination], big.NewInt(7))
	}
	controlled := &controlledRPC{
		t: t, artifacts: artifacts, scenario: scenario,
		beforeNative: beforeNative, afterNative: afterNative,
		beforeToken: beforeToken, afterToken: afterToken,
		gasUsed: "0x64", effectiveGasPrice: "0x2", rolledBackStateGas: "0x0", skippedStateGas: "0x0",
		selectedHashNumber: testSelectedBlock, receiptHashNumber: testReceiptBlock,
	}
	controlled.server = httptest.NewServer(http.HandlerFunc(controlled.handle))
	t.Cleanup(controlled.server.Close)
	return controlled
}

func (c *controlledRPC) client(t *testing.T) RPC {
	t.Helper()
	client, err := NewHTTPRPC(HTTPRPCOptions{Endpoint: c.server.URL, AllowHTTP: true, Timeout: 2 * time.Second})
	require.NoError(t, err)
	return client
}

func (c *controlledRPC) counts() (calls, submissions int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.calls, c.submissions
}

func decodeRequest(t *testing.T, request *http.Request) (uint64, string, json.RawMessage) {
	t.Helper()
	var body struct {
		JSONRPC string          `json:"jsonrpc"`
		ID      uint64          `json:"id"`
		Method  string          `json:"method"`
		Params  json.RawMessage `json:"params"`
	}
	require.NoError(t, json.NewDecoder(request.Body).Decode(&body))
	require.Equal(t, "2.0", body.JSONRPC)
	return body.ID, body.Method, body.Params
}

func writeResult(t *testing.T, writer http.ResponseWriter, id uint64, result any) {
	t.Helper()
	writer.Header().Set("Content-Type", "application/json")
	require.NoError(t, json.NewEncoder(writer).Encode(map[string]any{"jsonrpc": "2.0", "id": id, "result": result}))
}

func parseParams(t *testing.T, raw json.RawMessage) []json.RawMessage {
	t.Helper()
	var params []json.RawMessage
	require.NoError(t, json.Unmarshal(raw, &params))
	return params
}

func rawString(t *testing.T, raw json.RawMessage) string {
	t.Helper()
	var value string
	require.NoError(t, json.Unmarshal(raw, &value))
	return strings.ToLower(value)
}

func stateSelectorHash(t *testing.T, raw json.RawMessage) string {
	t.Helper()
	var selector blockHashSelector
	require.NoError(t, json.Unmarshal(raw, &selector), "state reads must use an EIP-1898 block-hash selector")
	require.True(t, selector.RequireCanonical)
	_, err := validateHash("state selector block hash", selector.BlockHash)
	require.NoError(t, err)
	return strings.ToLower(selector.BlockHash)
}

func abiWord(value *big.Int) string { return "0x" + fmt.Sprintf("%064x", value) }

func (c *controlledRPC) handle(writer http.ResponseWriter, request *http.Request) {
	id, method, rawParams := decodeRequest(c.t, request)
	c.mu.Lock()
	c.calls++
	c.mu.Unlock()
	params := parseParams(c.t, rawParams)
	switch method {
	case "web3_clientVersion":
		writeResult(c.t, writer, id, testClientVersion)
	case "net_version":
		writeResult(c.t, writer, id, fmt.Sprintf("%d", testChainID))
	case "eth_chainId":
		writeResult(c.t, writer, id, uintQuantity(testChainID))
	case "eth_getBlockByNumber":
		number := rawString(c.t, params[0])
		hash := repeatedHex(0xa1, 32)
		parentHash := repeatedHex(0x90, 32)
		transactions := []string{}
		if number == "0x0" {
			hash = repeatedHex(0xa0, 32)
			parentHash = repeatedHex(0x00, 32)
		} else if number == testSelectedBlock {
			c.mu.Lock()
			c.selectedNumberCalls++
			if c.reorgSelectedAfterRead && c.selectedNumberCalls > 1 {
				hash = repeatedHex(0xaf, 32)
			}
			c.mu.Unlock()
		} else if number == testReceiptBlock {
			hash = repeatedHex(0xa2, 32)
			parentHash = repeatedHex(0xa1, 32)
			transactions = []string{c.artifacts.hash}
		}
		writeResult(c.t, writer, id, map[string]any{"number": number, "hash": hash, "parentHash": parentHash, "transactions": transactions})
	case "eth_getBlockByHash":
		hash := rawString(c.t, params[0])
		number := c.selectedHashNumber
		parentHash := repeatedHex(0x90, 32)
		transactions := []string{}
		switch hash {
		case repeatedHex(0xa0, 32):
			number = "0x0"
			parentHash = repeatedHex(0x00, 32)
		case repeatedHex(0xa1, 32):
			number = c.selectedHashNumber
		case repeatedHex(0xa2, 32):
			number = c.receiptHashNumber
			parentHash = repeatedHex(0xa1, 32)
			transactions = []string{c.artifacts.hash}
		default:
			c.t.Fatalf("unexpected block hash %s", hash)
		}
		writeResult(c.t, writer, id, map[string]any{"number": number, "hash": hash, "parentHash": parentHash, "transactions": transactions})
	case "eth_getCode":
		address := rawString(c.t, params[0])
		_ = stateSelectorHash(c.t, params[1])
		code := []byte{}
		switch address {
		case c.artifacts.factory:
			code = c.artifacts.factoryCode
		case c.artifacts.implementation:
			code = c.artifacts.implCode
		case c.artifacts.source:
			code = c.artifacts.runtimeCode
		}
		writeResult(c.t, writer, id, codeHex(code))
	case "eth_getBalance":
		address, blockHash := rawString(c.t, params[0]), stateSelectorHash(c.t, params[1])
		balances := c.beforeNative
		if blockHash == repeatedHex(0xa2, 32) {
			balances = c.afterNative
		}
		writeResult(c.t, writer, id, quantity(balances[address]))
	case "eth_call":
		var call map[string]string
		require.NoError(c.t, json.Unmarshal(params[0], &call))
		owner := "0x" + strings.ToLower(call["data"])[len(call["data"])-40:]
		blockHash := stateSelectorHash(c.t, params[1])
		balances := c.beforeToken
		if blockHash == repeatedHex(0xa2, 32) {
			balances = c.afterToken
		}
		writeResult(c.t, writer, id, abiWord(balances[owner]))
	case "eth_sendRawTransaction":
		require.Equal(c.t, "0x"+hex.EncodeToString(c.artifacts.raw), rawString(c.t, params[0]))
		c.mu.Lock()
		c.submissions++
		c.mu.Unlock()
		writeResult(c.t, writer, id, c.artifacts.hash)
	case "eth_getTransactionReceipt":
		writeResult(c.t, writer, id, c.receipt())
	default:
		c.t.Fatalf("unexpected RPC method %s", method)
	}
}

func frame(status, stateGas string, logs []any) map[string]any {
	return map[string]any{"status": status, "gasUsed": []any{"0x1", stateGas}, "logs": logs}
}

func (c *controlledRPC) receipt() map[string]any {
	transferLog := []any{map[string]any{"address": c.artifacts.token, "topics": []any{}, "data": "0x"}}
	failureLogs := []any{}
	if c.leakedFailureLog {
		failureLogs = transferLog
	}
	frames := []any{frame("0x1", "0x0", []any{})}
	topLogs := []any{}
	switch c.scenario {
	case ScenarioSuccess:
		frames = append(frames, frame("0x1", "0x1", []any{}), frame("0x1", "0x1", transferLog))
		topLogs = transferLog
	case ScenarioLastTransferReverts:
		frames = append(frames, frame("0x1", c.rolledBackStateGas, failureLogs), frame("0x0", c.rolledBackStateGas, []any{}))
		topLogs = failureLogs
	case ScenarioFirstTransferReverts:
		frames = append(frames, frame("0x0", c.rolledBackStateGas, []any{}), frame("0x2", c.skippedStateGas, []any{}))
	}
	return map[string]any{
		"transactionHash": c.artifacts.hash, "blockHash": repeatedHex(0xa2, 32), "blockNumber": testReceiptBlock,
		"payer": c.artifacts.source, "gasUsed": c.gasUsed, "effectiveGasPrice": c.effectiveGasPrice, "cumulativeGasUsed": c.gasUsed,
		"type": "0x6", "logs": topLogs, "frameReceipts": frames,
	}
}

func TestQualifyControlledClientScenarios(t *testing.T) {
	for _, scenario := range []string{ScenarioSuccess, ScenarioLastTransferReverts, ScenarioFirstTransferReverts} {
		t.Run(scenario, func(t *testing.T) {
			artifacts := newTestArtifacts(t, scenario)
			controlled := newControlledRPC(t, artifacts, scenario)
			evidence, err := Qualify(context.Background(), artifacts.inputs, Options{
				RPC: controlled.client(t), ReceiptTimeout: time.Second, PollInterval: 10 * time.Millisecond,
				Verify: func(publicKey, message, signature []byte) bool { return true },
			})
			require.NoError(t, err)
			require.Equal(t, "passed", evidence.Status)
			require.Equal(t, "passed", evidence.Qualification.EphemeralControlledClient)
			require.Equal(t, "pending", evidence.Qualification.PersistentNetworkQ33)
			require.True(t, evidence.Transaction.SubmissionAttempted)
			require.True(t, evidence.Transaction.ReceiptObserved)
			require.Equal(t, "200", evidence.Fee.Amount)
			require.Equal(t, "200", artifacts.plan.Action.MaxFee.String())
			require.NotEmpty(t, evidence.Receipt.Frames)
			for _, assertion := range evidence.Assertions {
				require.Truef(t, assertion.Passed, "assertion %s failed: %s", assertion.Name, assertion.Detail)
			}
			_, submissions := controlled.counts()
			require.Equal(t, 1, submissions)
		})
	}
}

func TestReceiptTotalFeeCannotExceedSignedBudget(t *testing.T) {
	t.Run("fee 200 exceeds budget 100", func(t *testing.T) {
		artifacts := newTestArtifactsWithMaxFee(t, ScenarioSuccess, 100)
		controlled := newControlledRPC(t, artifacts, ScenarioSuccess)
		evidence, err := Qualify(context.Background(), artifacts.inputs, Options{
			RPC: controlled.client(t), ReceiptTimeout: time.Second, PollInterval: 10 * time.Millisecond,
			Verify: func(publicKey, message, signature []byte) bool { return true },
		})
		require.ErrorContains(t, err, "total fee exceeds the signed max_fee budget")
		require.Equal(t, "failed", evidence.Status)
		require.Contains(t, evidence.Assertions, Assertion{
			Name: "receipt-total-fee-within-signed-budget", Passed: false,
			Detail: "signed max_fee budget 100; receipt total fee 200",
		})
		_, submissions := controlled.counts()
		require.Equal(t, 1, submissions)
	})

	t.Run("fee equals budget", func(t *testing.T) {
		artifacts := newTestArtifactsWithMaxFee(t, ScenarioSuccess, 200)
		controlled := newControlledRPC(t, artifacts, ScenarioSuccess)
		evidence, err := Qualify(context.Background(), artifacts.inputs, Options{
			RPC: controlled.client(t), ReceiptTimeout: time.Second, PollInterval: 10 * time.Millisecond,
			Verify: func(publicKey, message, signature []byte) bool { return true },
		})
		require.NoError(t, err)
		require.Contains(t, evidence.Assertions, Assertion{
			Name: "receipt-total-fee-within-signed-budget", Passed: true,
			Detail: "signed max_fee budget 200; receipt total fee 200",
		})
	})
}

func TestReceiptTotalFeeOverflowIsRejected(t *testing.T) {
	artifacts := newTestArtifacts(t, ScenarioSuccess)
	controlled := newControlledRPC(t, artifacts, ScenarioSuccess)
	controlled.gasUsed = "0x" + strings.Repeat("f", 64)
	evidence, err := Qualify(context.Background(), artifacts.inputs, Options{
		RPC: controlled.client(t), ReceiptTimeout: time.Second, PollInterval: 10 * time.Millisecond,
		Verify: func(publicKey, message, signature []byte) bool { return true },
	})
	require.ErrorContains(t, err, "total fee multiplication overflows uint256")
	require.Equal(t, "failed", evidence.Status)
	found := false
	for _, assertion := range evidence.Assertions {
		found = found || assertion.Name == "receipt-total-fee-does-not-overflow" && !assertion.Passed
	}
	require.True(t, found)
}

func TestQualificationRejectsInvalidRolledBackAndSkippedStateGas(t *testing.T) {
	tests := []struct {
		name, scenario, assertion string
		configure                 func(*controlledRPC)
	}{
		{
			name: "rolled-back sender frame", scenario: ScenarioLastTransferReverts,
			assertion: "atomic-last-failure-state-gas-rolled-back",
			configure: func(controlled *controlledRPC) { controlled.rolledBackStateGas = "0x1" },
		},
		{
			name: "skipped sender frame", scenario: ScenarioFirstTransferReverts,
			assertion: "atomic-first-failure-state-gas-zero",
			configure: func(controlled *controlledRPC) { controlled.skippedStateGas = "0x1" },
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			artifacts := newTestArtifacts(t, test.scenario)
			controlled := newControlledRPC(t, artifacts, test.scenario)
			test.configure(controlled)
			evidence, err := Qualify(context.Background(), artifacts.inputs, Options{
				RPC: controlled.client(t), ReceiptTimeout: time.Second, PollInterval: 10 * time.Millisecond,
				Verify: func(publicKey, message, signature []byte) bool { return true },
			})
			require.ErrorContains(t, err, "acceptance assertion")
			require.Equal(t, "failed", evidence.Status)
			found := false
			for _, assertion := range evidence.Assertions {
				found = found || assertion.Name == test.assertion && !assertion.Passed
			}
			require.True(t, found)
		})
	}
}

func TestQualificationRejectsMixedAndReorgedBlockEvidence(t *testing.T) {
	t.Run("selected hash resolves to a different number", func(t *testing.T) {
		artifacts := newTestArtifacts(t, ScenarioSuccess)
		controlled := newControlledRPC(t, artifacts, ScenarioSuccess)
		controlled.selectedHashNumber = "0xf"
		evidence, err := Qualify(context.Background(), artifacts.inputs, Options{
			RPC: controlled.client(t), ReceiptTimeout: time.Second, PollInterval: 10 * time.Millisecond,
			Verify: func(publicKey, message, signature []byte) bool { return true },
		})
		require.ErrorContains(t, err, "number and hash views disagree")
		require.False(t, evidence.Transaction.SubmissionAttempted)
	})

	t.Run("selected number is reorged after hash-pinned reads", func(t *testing.T) {
		artifacts := newTestArtifacts(t, ScenarioSuccess)
		controlled := newControlledRPC(t, artifacts, ScenarioSuccess)
		controlled.reorgSelectedAfterRead = true
		evidence, err := Qualify(context.Background(), artifacts.inputs, Options{
			RPC: controlled.client(t), ReceiptTimeout: time.Second, PollInterval: 10 * time.Millisecond,
			Verify: func(publicKey, message, signature []byte) bool { return true },
		})
		require.ErrorContains(t, err, "selected block changed during preflight")
		require.False(t, evidence.Transaction.SubmissionAttempted)
	})

	t.Run("receipt hash resolves to a different number", func(t *testing.T) {
		artifacts := newTestArtifacts(t, ScenarioSuccess)
		controlled := newControlledRPC(t, artifacts, ScenarioSuccess)
		controlled.receiptHashNumber = "0x12"
		evidence, err := Qualify(context.Background(), artifacts.inputs, Options{
			RPC: controlled.client(t), ReceiptTimeout: time.Second, PollInterval: 10 * time.Millisecond,
			Verify: func(publicKey, message, signature []byte) bool { return true },
		})
		require.ErrorContains(t, err, "different block number")
		require.True(t, evidence.Transaction.SubmissionAttempted)
		require.True(t, evidence.Transaction.ReceiptObserved)
	})
}

func TestPreflightMismatchRefusesSubmission(t *testing.T) {
	artifacts := newTestArtifacts(t, ScenarioSuccess)
	artifacts.spec.GenesisHash = repeatedHex(0xff, 32)
	artifacts.inputs.Spec, _ = json.Marshal(artifacts.spec)
	controlled := newControlledRPC(t, artifacts, ScenarioSuccess)
	evidence, err := Qualify(context.Background(), artifacts.inputs, Options{
		RPC: controlled.client(t), ReceiptTimeout: time.Second, PollInterval: 10 * time.Millisecond,
		Verify: func(publicKey, message, signature []byte) bool { return true },
	})
	require.ErrorContains(t, err, "genesis-hash mismatch")
	require.Equal(t, "preflight-refused", evidence.Status)
	require.False(t, evidence.Transaction.SubmissionAttempted)
	_, submissions := controlled.counts()
	require.Zero(t, submissions)
}

func TestCommittedHashMismatchMakesNoRPCCalls(t *testing.T) {
	artifacts := newTestArtifacts(t, ScenarioSuccess)
	artifacts.inputs.CommittedHash = []byte(repeatedHex(0xee, 32) + "\n")
	controlled := newControlledRPC(t, artifacts, ScenarioSuccess)
	evidence, err := Qualify(context.Background(), artifacts.inputs, Options{
		RPC: controlled.client(t), ReceiptTimeout: time.Second, PollInterval: 10 * time.Millisecond,
		Verify: func(publicKey, message, signature []byte) bool { return true },
	})
	require.ErrorContains(t, err, "persisted T05 export verification failed")
	require.False(t, evidence.Transaction.SubmissionAttempted)
	calls, submissions := controlled.counts()
	require.Zero(t, calls)
	require.Zero(t, submissions)
}

func TestQualificationRejectsRolledBackLogsAndNonzeroFailureDelta(t *testing.T) {
	t.Run("rolled-back log remains", func(t *testing.T) {
		artifacts := newTestArtifacts(t, ScenarioLastTransferReverts)
		controlled := newControlledRPC(t, artifacts, ScenarioLastTransferReverts)
		controlled.leakedFailureLog = true
		evidence, err := Qualify(context.Background(), artifacts.inputs, Options{
			RPC: controlled.client(t), ReceiptTimeout: time.Second, PollInterval: 10 * time.Millisecond,
			Verify: func(publicKey, message, signature []byte) bool { return true },
		})
		require.ErrorContains(t, err, "acceptance assertion")
		require.Equal(t, "failed", evidence.Status)
		require.Contains(t, evidence.Assertions, Assertion{
			Name: "atomic-last-failure-logs-rolled-back", Passed: false,
			Detail: "all SENDER-frame and transaction logs are empty after group rollback",
		})
	})

	t.Run("failure changes token balance", func(t *testing.T) {
		artifacts := newTestArtifacts(t, ScenarioFirstTransferReverts)
		controlled := newControlledRPC(t, artifacts, ScenarioFirstTransferReverts)
		controlled.afterToken[artifacts.destination].Add(controlled.afterToken[artifacts.destination], big.NewInt(1))
		evidence, err := Qualify(context.Background(), artifacts.inputs, Options{
			RPC: controlled.client(t), ReceiptTimeout: time.Second, PollInterval: 10 * time.Millisecond,
			Verify: func(publicKey, message, signature []byte) bool { return true },
		})
		require.ErrorContains(t, err, "acceptance assertion")
		require.Equal(t, "failed", evidence.Status)
		failed := false
		for _, assertion := range evidence.Assertions {
			failed = failed || (strings.HasPrefix(assertion.Name, "token-destination-delta:") && !assertion.Passed)
		}
		require.True(t, failed)
	})
}

func TestFalseReturningTokenDeclarationRefusedBeforeRPC(t *testing.T) {
	artifacts := newTestArtifacts(t, ScenarioSuccess)
	artifacts.inputs.Plan = bytes.Replace(artifacts.inputs.Plan, []byte(`"revert-on-failure"`), []byte(`"returns-bool"`), 1)
	controlled := newControlledRPC(t, artifacts, ScenarioSuccess)
	evidence, err := Qualify(context.Background(), artifacts.inputs, Options{
		RPC: controlled.client(t), ReceiptTimeout: time.Second, PollInterval: 10 * time.Millisecond,
		Verify: func(publicKey, message, signature []byte) bool { return true },
	})
	require.ErrorContains(t, err, "unsupported token semantics")
	require.False(t, evidence.Transaction.SubmissionAttempted)
	calls, submissions := controlled.counts()
	require.Zero(t, calls)
	require.Zero(t, submissions)
}
