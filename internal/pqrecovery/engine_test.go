// Copyright (C) 2021 io finnet group, inc.
// SPDX-License-Identifier: AGPL-3.0-or-later
// Full license text available in LICENSE file in repository root.

package pqrecovery

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/IoFinnet/io-vault-disaster-recovery-cli/internal/prawnsframe"
	"github.com/iofinnet/tss-lib/v4/tss/prawns/recovery"
	"github.com/stretchr/testify/require"
)

type fakeAuthority struct {
	mu                sync.Mutex
	state             *AnchorState
	token             uint64
	held              uint64
	acquires          int
	applyThenError    bool
	errorWithoutApply bool
}

func (a *fakeAuthority) Acquire(_ context.Context, request AcquireRequest) (Lease, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.acquires++
	if a.held != 0 {
		return Lease{}, errors.New("writer already leased")
	}
	var state AnchorState
	if a.state == nil {
		if request.Local != nil || len(request.FirstUseEvidence) == 0 {
			return Lease{}, errors.New("first-use evidence required")
		}
		state = AnchorState{AuthorityRoot: request.AuthorityRoot, AuthorityID: "11111111111111111111111111111111",
			KeyID: request.KeyID, KeyEpoch: request.KeyEpoch, ManifestHash: request.ManifestHash,
			Generation: 1, NextIndex: recovery.RecoveryFirst, Head: zeroHex(32)}
		a.state = &state
	} else {
		if request.Local == nil || *request.Local != *a.state {
			return Lease{}, errors.New("stale or missing journal")
		}
		state = *a.state
		if len(request.HandoverEvidence) != 0 {
			state.Generation++
			state.AuthorityID = "22222222222222222222222222222222"
			a.state = &state
		}
	}
	a.token++
	a.held = a.token
	return Lease{Token: []byte{byte(a.token)}, State: state}, nil
}

func (a *fakeAuthority) Commit(_ context.Context, lease Lease, expected, next AnchorState) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.held == 0 || len(lease.Token) != 1 || uint64(lease.Token[0]) != a.held {
		return errors.New("fenced lease")
	}
	if a.state == nil || *a.state != expected {
		return errors.New("compare-and-set failed")
	}
	if a.errorWithoutApply {
		a.errorWithoutApply = false
		return errors.New("write result unavailable")
	}
	*a.state = next
	if a.applyThenError {
		a.applyThenError = false
		return errors.New("lost acknowledgement")
	}
	return nil
}

func (a *fakeAuthority) Release(_ context.Context, lease Lease) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.held != 0 && len(lease.Token) == 1 && uint64(lease.Token[0]) == a.held {
		a.held = 0
	}
	return nil
}

func (a *fakeAuthority) snapshot() AnchorState {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.state == nil {
		return AnchorState{}
	}
	return *a.state
}

type secretTrackingAuthority struct {
	inner        fakeAuthority
	evidence     [][]byte
	issuedToken  []byte
	releaseToken []byte
	releaseErr   error
	invalidLease bool
}

func (a *secretTrackingAuthority) Acquire(ctx context.Context, request AcquireRequest) (Lease, error) {
	if len(request.FirstUseEvidence) != 0 {
		a.evidence = append(a.evidence, request.FirstUseEvidence)
	}
	if len(request.HandoverEvidence) != 0 {
		a.evidence = append(a.evidence, request.HandoverEvidence)
	}
	lease, err := a.inner.Acquire(ctx, request)
	if err != nil {
		return lease, err
	}
	a.issuedToken = lease.Token
	if a.invalidLease {
		lease.State.AuthorityRoot = zeroHex(16)
	}
	return lease, nil
}

func (a *secretTrackingAuthority) Commit(ctx context.Context, lease Lease, expected, next AnchorState) error {
	return a.inner.Commit(ctx, lease, expected, next)
}

func (a *secretTrackingAuthority) Release(ctx context.Context, lease Lease) error {
	a.releaseToken = lease.Token
	if a.releaseErr != nil {
		return a.releaseErr
	}
	return a.inner.Release(ctx, lease)
}

type recordingSigner struct {
	mu          sync.Mutex
	indices     []uint32
	fail        bool
	started     chan struct{}
	unblock     chan struct{}
	public      [32]byte
	authority   *fakeAuthority
	journalPath string
}

func testSignature(message []byte) []byte {
	sig := make([]byte, prawnsframe.SignatureSize)
	for i := range sig {
		sig[i] = message[i%len(message)]
	}
	return sig
}

func testVerify(_ []byte, message, signature []byte) bool {
	return bytes.Equal(signature, testSignature(message))
}

func (s *recordingSigner) Sign(_ context.Context, _ *recovery.Set, message []byte, reservation recovery.Reservation) (*recovery.Result, error) {
	index := binary.BigEndian.Uint32(reservation.Context[36:40])
	if s.authority != nil {
		journal, err := loadJournal(s.journalPath)
		if err != nil || journal == nil {
			return nil, errors.New("signer invoked without a durable local reservation")
		}
		local, err := journal.anchorState()
		if err != nil || local != s.authority.snapshot() || journal.NextIndex != index+1 {
			return nil, errors.New("signer invoked before the reservation was externally committed")
		}
	}
	s.mu.Lock()
	s.indices = append(s.indices, index)
	fail := s.fail
	s.fail = false
	started, unblock := s.started, s.unblock
	s.mu.Unlock()
	if started != nil {
		close(started)
	}
	if unblock != nil {
		<-unblock
	}
	if fail {
		return nil, errors.New("injected signer failure")
	}
	digest := sha256.Sum256(reservation.Context)
	return &recovery.Result{PublicKey: s.public, Signature: testSignature(message), Index: index, ContextDigest: digest}, nil
}

func (s *recordingSigner) calls() []uint32 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]uint32(nil), s.indices...)
}

type failOnce struct {
	point FaultPoint
	hit   bool
}

func (f *failOnce) Hit(point FaultPoint) error {
	if point == f.point && !f.hit {
		f.hit = true
		return errors.New("injected crash")
	}
	return nil
}

func syntheticMaterial() Material {
	var m Material
	copy(m.AuthorityRoot[:], bytes.Repeat([]byte{0xa1}, 16))
	copy(m.KeyID[:], bytes.Repeat([]byte{0xb2}, 16))
	copy(m.ManifestHash[:], bytes.Repeat([]byte{0xc3}, 32))
	m.KeyEpoch = 7
	return m
}

func number(v int64) prawnsframe.Number { return prawnsframe.Number{Int: new(big.Int).SetInt64(v)} }

func syntheticPlan(t *testing.T, nonce int64) *PreparedPlan {
	t.Helper()
	factory := prawnsframe.Hex(bytes.Repeat([]byte{0x11}, 20))
	implementation := prawnsframe.Hex(bytes.Repeat([]byte{0x22}, 20))
	public := prawnsframe.Hex(bytes.Repeat([]byte{0x33}, 32))
	cfg := prawnsframe.Config{ChainID: 701563864}
	copy(cfg.Factory[:], factory)
	copy(cfg.Implementation[:], implementation)
	var pk [32]byte
	copy(pk[:], public)
	sender := prawnsframe.AccountAddress(cfg, pk)
	destination := prawnsframe.Hex(bytes.Repeat([]byte{0x44}, 20))
	prepared, err := PreparePlan(Plan{
		ChainID: number(701563864), Factory: factory, Implementation: implementation, PublicKey: public,
		RecoveredFrameAccount: prawnsframe.Hex(sender[:]), Nonce: number(nonce), Deployed: true,
		MaxFeePerGas: number(1_000_000_000), MaxPriorityFeePerGas: number(100_000_000), ApprovedDestination: destination,
		Transfers: []Transfer{{Asset: AssetNative, Destination: destination, Amount: number(123), Gas: number(21_000)}},
	})
	require.NoError(t, err)
	return prepared
}

func runOptions(dir string, authority AuthorityProvider, signer Signer) Options {
	privateDir := filepath.Join(dir, "pq-state")
	journalPath := filepath.Join(privateDir, "authority.json")
	if recorder, ok := signer.(*recordingSigner); ok {
		if anchored, ok := authority.(*fakeAuthority); ok {
			recorder.authority = anchored
			recorder.journalPath = journalPath
		}
	}
	return Options{JournalPath: journalPath, ExportPath: filepath.Join(privateDir, "signed.raw"),
		Authority: authority, FirstUseEvidence: []byte("synthetic-root-proof"), Signer: signer, Verify: testVerify}
}

type cancelAfterAdmission struct {
	mu    sync.Mutex
	calls int
}

func (c *cancelAfterAdmission) Deadline() (time.Time, bool) { return time.Time{}, false }
func (c *cancelAfterAdmission) Done() <-chan struct{}       { return nil }
func (c *cancelAfterAdmission) Value(any) any               { return nil }
func (c *cancelAfterAdmission) Err() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.calls++
	if c.calls == 1 {
		return nil
	}
	return context.Canceled
}

func TestEngineReservationIsAcceptedByReviewedSigner(t *testing.T) {
	vector, err := os.ReadFile("../recoverypipeline/testdata/t01-recovery.json")
	require.NoError(t, err)
	var fixture struct {
		Payloads []json.RawMessage `json:"payloads"`
	}
	require.NoError(t, json.Unmarshal(vector, &fixture))
	require.Len(t, fixture.Payloads, 2)
	var identity struct {
		Entries []struct {
			VaultID string `json:"vaultId"`
		} `json:"entries"`
	}
	require.NoError(t, json.Unmarshal(fixture.Payloads[0], &identity))
	set, err := recovery.Load(identity.Entries[0].VaultID, fixture.Payloads[0], fixture.Payloads[1])
	require.NoError(t, err)
	defer set.Zero()
	material, err := NewMaterial(set)
	require.NoError(t, err)
	plan := syntheticPlan(t, 1)
	authority := new(fakeAuthority)
	called := false
	signer := SignerFunc(func(_ context.Context, set *recovery.Set, message []byte, reservation recovery.Reservation) (*recovery.Result, error) {
		called = true
		return recovery.Sign(&cancelAfterAdmission{}, set, message, reservation)
	})
	opts := runOptions(t.TempDir(), authority, signer)
	_, err = Run(context.Background(), material, plan, opts)
	require.ErrorIs(t, err, context.Canceled)
	require.True(t, called)
	journal, loadErr := loadJournal(opts.JournalPath)
	require.NoError(t, loadErr)
	require.Equal(t, uint64(1), journal.Sequence)
}

func TestCrashRetrySchedulesAndExactReexport(t *testing.T) {
	points := []struct {
		point      FaultPoint
		failClosed bool
		signed     bool
	}{
		{FaultBeforeReservation, false, false},
		{FaultAfterReservationAnchor, true, false},
		{FaultAfterReservationCommit, false, false},
		{FaultBeforeSigner, false, false},
		{FaultAfterSigner, false, false},
		{FaultAfterEnvelopeAnchor, true, true},
		{FaultAfterEnvelopeCommit, false, true},
		{FaultDuringExport, false, true},
	}
	for _, tc := range points {
		t.Run(string(tc.point), func(t *testing.T) {
			dir := t.TempDir()
			authority := new(fakeAuthority)
			plan := syntheticPlan(t, 1)
			signer := &recordingSigner{public: plan.PublicKey}
			opts := runOptions(dir, authority, signer)
			opts.Faults = &failOnce{point: tc.point}
			_, err := Run(context.Background(), syntheticMaterial(), plan, opts)
			require.Error(t, err)
			callsAfterCrash := len(signer.calls())
			if tc.point == FaultDuringExport {
				_, rawErr := os.ReadFile(opts.ExportPath)
				require.NoError(t, rawErr)
				_, hashErr := os.ReadFile(opts.ExportPath + ".txhash")
				require.ErrorIs(t, hashErr, os.ErrNotExist)
			}

			opts.Faults = nil
			out, retryErr := Run(context.Background(), syntheticMaterial(), plan, opts)
			if tc.failClosed {
				require.Error(t, retryErr)
				require.True(t, IsFailClosed(retryErr))
				return
			}
			require.NoError(t, retryErr)
			indices := signer.calls()
			seen := make(map[uint32]bool, len(indices))
			for _, index := range indices {
				require.False(t, seen[index], "signer index %d was invoked twice", index)
				seen[index] = true
			}
			if tc.signed {
				require.Equal(t, callsAfterCrash, len(indices))
			}
			callsBeforeReexport := len(signer.calls())
			firstEnvelope, firstHash := append([]byte(nil), out.Envelope...), out.TransactionHash
			again, err := Run(context.Background(), syntheticMaterial(), plan, opts)
			require.NoError(t, err)
			require.True(t, again.Reexported)
			require.Equal(t, firstEnvelope, again.Envelope)
			require.Equal(t, firstHash, again.TransactionHash)
			exported, err := os.ReadFile(opts.ExportPath)
			require.NoError(t, err)
			require.Equal(t, firstEnvelope, exported)
			hashText, err := os.ReadFile(opts.ExportPath + ".txhash")
			require.NoError(t, err)
			require.Equal(t, "0x"+hex.EncodeToString(firstHash[:])+"\n", string(hashText))
			require.Equal(t, callsBeforeReexport, len(signer.calls()))
		})
	}
}

func TestSignerFailureConsumesIndexAndChangedActionUsesFreshIndex(t *testing.T) {
	dir := t.TempDir()
	authority := new(fakeAuthority)
	plan1 := syntheticPlan(t, 1)
	signer := &recordingSigner{public: plan1.PublicKey, fail: true}
	opts := runOptions(dir, authority, signer)
	_, err := Run(context.Background(), syntheticMaterial(), plan1, opts)
	require.Error(t, err)
	out1, err := Run(context.Background(), syntheticMaterial(), plan1, opts)
	require.NoError(t, err)
	plan2 := syntheticPlan(t, 2)
	opts.ExportPath = filepath.Join(filepath.Dir(opts.JournalPath), "signed-nonce-2.raw")
	out2, err := Run(context.Background(), syntheticMaterial(), plan2, opts)
	require.NoError(t, err)
	require.Equal(t, []uint32{recovery.RecoveryFirst, recovery.RecoveryFirst + 1, recovery.RecoveryFirst + 2}, signer.calls())
	require.NotEqual(t, out1.SigningHash, out2.SigningHash)
	require.NotEqual(t, out1.Index, out2.Index)
}

func TestUnsupportedTokenRejectedBeforeAuthorityOrSigner(t *testing.T) {
	authority := new(fakeAuthority)
	signer := new(recordingSigner)
	plan := syntheticPlan(t, 1)
	destination := prawnsframe.Hex(bytes.Repeat([]byte{0x44}, 20))
	_, err := PreparePlan(Plan{
		ChainID: number(1), Factory: prawnsframe.Hex(bytes.Repeat([]byte{1}, 20)), Implementation: prawnsframe.Hex(bytes.Repeat([]byte{2}, 20)),
		PublicKey: prawnsframe.Hex(bytes.Repeat([]byte{3}, 32)), RecoveredFrameAccount: prawnsframe.Hex(plan.Sender[:]), Nonce: number(1),
		MaxFeePerGas: number(2), MaxPriorityFeePerGas: number(1), ApprovedDestination: destination,
		Transfers: []Transfer{{Asset: AssetQualifiedERC20, Token: prawnsframe.Hex(bytes.Repeat([]byte{5}, 20)), Destination: destination, Amount: number(1), Gas: number(50_000), TokenSemantics: "returns-bool"}},
	})
	require.ErrorContains(t, err, "unsupported token semantics")
	require.Zero(t, authority.acquires)
	require.Empty(t, signer.calls())
}

func copyFile(t *testing.T, from, to string) {
	t.Helper()
	data, err := os.ReadFile(from)
	require.NoError(t, err)
	require.NoError(t, ensurePrivateDir(filepath.Dir(to)))
	require.NoError(t, atomicWrite(to, data, nil))
}

func TestRollbackCloneMissingJournalAndFencedHandover(t *testing.T) {
	host1, host2 := t.TempDir(), t.TempDir()
	authority := new(fakeAuthority)
	plan1 := syntheticPlan(t, 1)
	signer := &recordingSigner{public: plan1.PublicKey}
	opts1 := runOptions(host1, authority, signer)
	_, err := Run(context.Background(), syntheticMaterial(), plan1, opts1)
	require.NoError(t, err)
	copyFile(t, opts1.JournalPath, filepath.Join(host2, "pq-state", "authority.json"))

	// Advance host 1. The copied rollback on host 2 is now stale.
	opts1.ExportPath = filepath.Join(filepath.Dir(opts1.JournalPath), "signed-2.raw")
	_, err = Run(context.Background(), syntheticMaterial(), syntheticPlan(t, 2), opts1)
	require.NoError(t, err)
	opts2 := runOptions(host2, authority, signer)
	_, err = Run(context.Background(), syntheticMaterial(), syntheticPlan(t, 3), opts2)
	require.ErrorIs(t, err, ErrRollback)

	// A missing journal cannot re-enrol against an existing anchor.
	require.NoError(t, os.Remove(opts1.JournalPath))
	_, err = Run(context.Background(), syntheticMaterial(), syntheticPlan(t, 4), opts1)
	require.ErrorIs(t, err, ErrRollback)

	// Restore current state to host 2, then perform an authenticated handover.
	currentPath := filepath.Join(host1, "restored-current.json")
	// The authoritative local file was deliberately removed, so use a fresh
	// setup to exercise the successful handover and old-host fence.
	hostA, hostB := t.TempDir(), t.TempDir()
	authority2 := new(fakeAuthority)
	optsA := runOptions(hostA, authority2, signer)
	_, err = Run(context.Background(), syntheticMaterial(), plan1, optsA)
	require.NoError(t, err)
	_ = currentPath
	copyFile(t, optsA.JournalPath, filepath.Join(hostB, "pq-state", "authority.json"))
	optsB := runOptions(hostB, authority2, signer)
	optsB.HandoverEvidence = []byte("fenced-handover")
	_, err = Run(context.Background(), syntheticMaterial(), syntheticPlan(t, 5), optsB)
	require.NoError(t, err)
	_, err = Run(context.Background(), syntheticMaterial(), syntheticPlan(t, 6), optsA)
	require.ErrorIs(t, err, ErrRollback)
}

func TestConcurrentWritersAndLocalLock(t *testing.T) {
	hostA, hostB := t.TempDir(), t.TempDir()
	authority := new(fakeAuthority)
	initial := syntheticPlan(t, 1)
	seedSigner := &recordingSigner{public: initial.PublicKey}
	optsA := runOptions(hostA, authority, seedSigner)
	_, err := Run(context.Background(), syntheticMaterial(), initial, optsA)
	require.NoError(t, err)
	copyFile(t, optsA.JournalPath, filepath.Join(hostB, "pq-state", "authority.json"))

	blocking := &recordingSigner{public: initial.PublicKey, started: make(chan struct{}), unblock: make(chan struct{})}
	optsA.Signer = blocking
	optsA.ExportPath = filepath.Join(filepath.Dir(optsA.JournalPath), "signed-2.raw")
	done := make(chan error, 1)
	go func() {
		_, err := Run(context.Background(), syntheticMaterial(), syntheticPlan(t, 2), optsA)
		done <- err
	}()
	<-blocking.started
	optsB := runOptions(hostB, authority, blocking)
	_, secondErr := Run(context.Background(), syntheticMaterial(), syntheticPlan(t, 3), optsB)
	require.Error(t, secondErr)
	close(blocking.unblock)
	require.NoError(t, <-done)
	require.Len(t, blocking.calls(), 1)

	lock, err := acquireLocalLock(optsA.JournalPath)
	require.NoError(t, err)
	_, err = acquireLocalLock(optsA.JournalPath)
	require.ErrorIs(t, err, ErrConcurrentWriter)
	require.NoError(t, lock.release())
}

func TestUncertainWriteFailsClosed(t *testing.T) {
	dir := t.TempDir()
	authority := new(fakeAuthority)
	plan := syntheticPlan(t, 1)
	signer := &recordingSigner{public: plan.PublicKey}
	opts := runOptions(dir, authority, signer)
	_, err := Run(context.Background(), syntheticMaterial(), plan, opts)
	require.NoError(t, err)
	authority.applyThenError = true
	_, err = Run(context.Background(), syntheticMaterial(), syntheticPlan(t, 2), opts)
	require.ErrorIs(t, err, ErrUncertainWrite)
	_, err = Run(context.Background(), syntheticMaterial(), syntheticPlan(t, 2), opts)
	require.ErrorIs(t, err, ErrUncertainWrite)
}

func TestUnacknowledgedWriteWithoutRemoteAdvanceStillFailsClosed(t *testing.T) {
	dir := t.TempDir()
	authority := new(fakeAuthority)
	plan := syntheticPlan(t, 1)
	signer := &recordingSigner{public: plan.PublicKey}
	opts := runOptions(dir, authority, signer)
	_, err := Run(context.Background(), syntheticMaterial(), plan, opts)
	require.NoError(t, err)
	authority.errorWithoutApply = true
	_, err = Run(context.Background(), syntheticMaterial(), syntheticPlan(t, 2), opts)
	require.ErrorIs(t, err, ErrUncertainWrite)
	_, err = Run(context.Background(), syntheticMaterial(), syntheticPlan(t, 2), opts)
	require.ErrorIs(t, err, ErrUncertainWrite)
}

func TestEnvelopeCorruptionRefusedWithoutSignerCall(t *testing.T) {
	dir := t.TempDir()
	authority := new(fakeAuthority)
	plan := syntheticPlan(t, 1)
	signer := &recordingSigner{public: plan.PublicKey}
	opts := runOptions(dir, authority, signer)
	_, err := Run(context.Background(), syntheticMaterial(), plan, opts)
	require.NoError(t, err)
	calls := len(signer.calls())
	journal, err := loadJournal(opts.JournalPath)
	require.NoError(t, err)
	journal.Records[0].Envelope[len(journal.Records[0].Envelope)-1] ^= 1
	require.NoError(t, writeJournal(opts.JournalPath, journal))
	state, err := journal.anchorState()
	require.NoError(t, err)
	authority.mu.Lock()
	authority.state = &state
	authority.mu.Unlock()
	_, err = Run(context.Background(), syntheticMaterial(), plan, opts)
	require.ErrorIs(t, err, ErrCorruptEnvelope)
	require.Equal(t, calls, len(signer.calls()))
}

func TestStateAndExportSecurity(t *testing.T) {
	dir := t.TempDir()
	authority := new(fakeAuthority)
	plan := syntheticPlan(t, 1)
	signer := &recordingSigner{public: plan.PublicKey}
	opts := runOptions(dir, authority, signer)
	_, err := Run(context.Background(), syntheticMaterial(), plan, opts)
	require.NoError(t, err)
	for _, path := range []string{opts.JournalPath, opts.ExportPath, opts.ExportPath + ".txhash"} {
		require.NoError(t, validatePrivateFile(path, "recovery output"))
	}
	require.NoError(t, validatePrivateDir(filepath.Dir(opts.JournalPath)))
}

func TestAuthoritySecretsClearedAfterFailedRelease(t *testing.T) {
	authority := &secretTrackingAuthority{releaseErr: errors.New("injected release failure")}
	plan := syntheticPlan(t, 1)
	signer := &recordingSigner{public: plan.PublicKey}
	opts := runOptions(t.TempDir(), authority, signer)
	firstUse := opts.FirstUseEvidence

	_, err := Run(context.Background(), syntheticMaterial(), plan, opts)
	require.ErrorContains(t, err, "release authority lease")
	require.Len(t, authority.evidence, 1)
	require.True(t, allBytesZero(authority.evidence[0]))
	require.True(t, allBytesZero(authority.issuedToken))
	require.True(t, allBytesZero(authority.releaseToken))
	// Run owns and clears an internal request copy. The caller retains ownership
	// of its evidence buffer so it can decide its own lifecycle.
	require.False(t, allBytesZero(firstUse))
}

func TestAuthoritySecretsClearedOnLeaseValidationErrorAndFailedRelease(t *testing.T) {
	authority := &secretTrackingAuthority{
		invalidLease: true,
		releaseErr:   errors.New("injected release failure"),
	}
	plan := syntheticPlan(t, 1)
	signer := &recordingSigner{public: plan.PublicKey}
	opts := runOptions(t.TempDir(), authority, signer)

	_, err := Run(context.Background(), syntheticMaterial(), plan, opts)
	require.ErrorIs(t, err, ErrAuthorityMismatch)
	require.Empty(t, signer.calls())
	require.Len(t, authority.evidence, 1)
	require.True(t, allBytesZero(authority.evidence[0]))
	require.True(t, allBytesZero(authority.issuedToken))
	require.True(t, allBytesZero(authority.releaseToken))
}

func TestFirstUseRequiresRootEvidence(t *testing.T) {
	dir := t.TempDir()
	authority := new(fakeAuthority)
	plan := syntheticPlan(t, 1)
	signer := &recordingSigner{public: plan.PublicKey}
	opts := runOptions(dir, authority, signer)
	opts.FirstUseEvidence = nil
	_, err := Run(context.Background(), syntheticMaterial(), plan, opts)
	require.ErrorContains(t, err, "first use requires authority-root evidence")
	require.Zero(t, authority.acquires)
	require.Empty(t, signer.calls())
}

func TestExhaustion(t *testing.T) {
	journal := &Journal{NextIndex: recovery.RecoveryEnd}
	_, err := appendReservation(journal, [32]byte{1})
	require.ErrorIs(t, err, ErrExhausted)
}

func TestPlanAlwaysEmitsAtomicOrderedSenderGroup(t *testing.T) {
	factory := prawnsframe.Hex(bytes.Repeat([]byte{0x10}, 20))
	implementation := prawnsframe.Hex(bytes.Repeat([]byte{0x20}, 20))
	public := prawnsframe.Hex(bytes.Repeat([]byte{0x30}, 32))
	destination := prawnsframe.Hex(bytes.Repeat([]byte{0x40}, 20))
	cfg := prawnsframe.Config{ChainID: 9}
	copy(cfg.Factory[:], factory)
	copy(cfg.Implementation[:], implementation)
	var pk [32]byte
	copy(pk[:], public)
	sender := prawnsframe.AccountAddress(cfg, pk)
	plan, err := PreparePlan(Plan{
		ChainID: number(9), Factory: factory, Implementation: implementation, PublicKey: public,
		RecoveredFrameAccount: prawnsframe.Hex(sender[:]), Nonce: number(3), Deployed: true,
		MaxFeePerGas: number(20), MaxPriorityFeePerGas: number(2), ApprovedDestination: destination,
		Transfers: []Transfer{
			{Asset: AssetNative, Destination: destination, Amount: number(1), Gas: number(21_000)},
			{Asset: AssetNative, Destination: destination, Amount: number(2), Gas: number(22_000)},
		},
	})
	require.NoError(t, err)
	var to prawnsframe.Address
	copy(to[:], destination)
	manual := prawnsframe.Transaction{Config: cfg, PublicKey: pk, Nonce: 3, Deployed: true,
		MaxFee: big.NewInt(20), PriorityFee: big.NewInt(2), AtomicCalls: true,
		Calls: []prawnsframe.Call{{To: to, Value: big.NewInt(1), Gas: 21_000}, {To: to, Value: big.NewInt(2), Gas: 22_000}}}
	atomic, err := prawnsframe.Prepare(manual)
	require.NoError(t, err)
	require.Equal(t, atomic.Digest, plan.Frame.Digest)
	manual.AtomicCalls = false
	independent, err := prawnsframe.Prepare(manual)
	require.NoError(t, err)
	require.NotEqual(t, independent.Digest, plan.Frame.Digest)
	manual.AtomicCalls = true
	manual.Calls[0], manual.Calls[1] = manual.Calls[1], manual.Calls[0]
	reordered, err := prawnsframe.Prepare(manual)
	require.NoError(t, err)
	require.NotEqual(t, reordered.Digest, plan.Frame.Digest)
}

func TestQualifiedTokenBuildsCanonicalTransfer(t *testing.T) {
	factory := prawnsframe.Hex(bytes.Repeat([]byte{1}, 20))
	implementation := prawnsframe.Hex(bytes.Repeat([]byte{2}, 20))
	public := prawnsframe.Hex(bytes.Repeat([]byte{3}, 32))
	destination := prawnsframe.Hex(bytes.Repeat([]byte{4}, 20))
	token := prawnsframe.Hex(bytes.Repeat([]byte{5}, 20))
	cfg := prawnsframe.Config{ChainID: 1}
	copy(cfg.Factory[:], factory)
	copy(cfg.Implementation[:], implementation)
	var pk [32]byte
	copy(pk[:], public)
	sender := prawnsframe.AccountAddress(cfg, pk)
	prepared, err := PreparePlan(Plan{ChainID: number(1), Factory: factory, Implementation: implementation, PublicKey: public,
		RecoveredFrameAccount: prawnsframe.Hex(sender[:]), Nonce: number(1), Deployed: true, MaxFeePerGas: number(2), MaxPriorityFeePerGas: number(1),
		ApprovedDestination: destination, Transfers: []Transfer{{Asset: AssetQualifiedERC20, Token: token, Destination: destination,
			Amount: number(9), Gas: number(50_000), TokenSemantics: TokenRevertOnFailure}}})
	require.NoError(t, err)
	require.Len(t, prepared.Frame.Digest, 32)
	require.Equal(t, hex.EncodeToString(prepared.Sender[:]), hex.EncodeToString(sender[:]))
}
