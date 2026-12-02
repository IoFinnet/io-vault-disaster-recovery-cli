// Copyright (C) 2021 io finnet group, inc.
// SPDX-License-Identifier: AGPL-3.0-or-later
// Full license text available in LICENSE file in repository root.

// Package pqrecovery implements the stateful offline PRAWNS disaster-recovery
// workflow around tss-lib's deliberately stateless recovery signer.
package pqrecovery

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"time"

	"github.com/IoFinnet/io-vault-disaster-recovery-cli/internal/prawnsframe"
	"github.com/iofinnet/tss-lib/v4/tss/prawns/recovery"
	"github.com/iofinnet/tss-lib/v4/tss/prawns/verifier"
)

type FaultPoint string

const (
	FaultBeforeReservation      FaultPoint = "before-reservation"
	FaultAfterReservationAnchor FaultPoint = "after-reservation-anchor"
	FaultAfterReservationCommit FaultPoint = "after-reservation-commit"
	FaultBeforeSigner           FaultPoint = "before-signer"
	FaultAfterSigner            FaultPoint = "after-signer"
	FaultAfterEnvelopeAnchor    FaultPoint = "after-envelope-anchor"
	FaultAfterEnvelopeCommit    FaultPoint = "after-envelope-commit"
	FaultDuringExport           FaultPoint = "during-export"
)

// FaultInjector is used by crash-schedule tests. Production callers leave it nil.
type FaultInjector interface{ Hit(FaultPoint) error }

type Signer interface {
	Sign(context.Context, *recovery.Set, []byte, recovery.Reservation) (*recovery.Result, error)
}

type SignerFunc func(context.Context, *recovery.Set, []byte, recovery.Reservation) (*recovery.Result, error)

func (f SignerFunc) Sign(ctx context.Context, set *recovery.Set, message []byte, r recovery.Reservation) (*recovery.Result, error) {
	return f(ctx, set, message, r)
}

type productionSigner struct{}

func (productionSigner) Sign(ctx context.Context, set *recovery.Set, message []byte, r recovery.Reservation) (*recovery.Result, error) {
	return recovery.Sign(ctx, set, message, r)
}

// Material is a validated three-slot-or-more PRAWNS recovery set and its public
// epoch identity. NewMaterial is the production constructor.
type Material struct {
	Set           *recovery.Set
	AuthorityRoot [16]byte
	KeyID         [16]byte
	KeyEpoch      uint32
	ManifestHash  [32]byte
}

func NewMaterial(set *recovery.Set) (Material, error) {
	if set == nil {
		return Material{}, fmt.Errorf("missing PRAWNS recovery set")
	}
	entries := set.Entries()
	if len(entries) < 3 {
		return Material{}, fmt.Errorf("PRAWNS recovery set has fewer than three distinct slots")
	}
	material := Material{Set: set, AuthorityRoot: [16]byte(set.AuthorityRoot())}
	material.KeyID = [16]byte(entries[0].KeyID)
	material.KeyEpoch = entries[0].KeyEpoch
	material.ManifestHash = [32]byte(entries[0].ManifestHash)
	for _, entry := range entries[1:] {
		if [16]byte(entry.KeyID) != material.KeyID || entry.KeyEpoch != material.KeyEpoch || [32]byte(entry.ManifestHash) != material.ManifestHash {
			return Material{}, fmt.Errorf("PRAWNS recovery set entries disagree on key epoch")
		}
	}
	return material, nil
}

// Options supplies the noncopyable authority, local audit journal and export.
// FirstUseEvidence is required only when no journal and no anchor state exist.
// HandoverEvidence asks the provider to fence an existing generation.
type Options struct {
	JournalPath      string
	ExportPath       string
	Authority        AuthorityProvider
	FirstUseEvidence []byte
	HandoverEvidence []byte
	Signer           Signer
	Verify           func(publicKey, message, signature []byte) bool
	Faults           FaultInjector
}

// Output contains the exact canonical action and signed transaction.
type Output struct {
	Sender          prawnsframe.Address
	SigningHash     [32]byte
	Envelope        []byte
	TransactionHash [32]byte
	Index           uint32
	Reexported      bool
}

func hit(faults FaultInjector, point FaultPoint) error {
	if faults == nil {
		return nil
	}
	return faults.Hit(point)
}

func materialStrings(m Material) (root, key, manifest string) {
	return hex.EncodeToString(m.AuthorityRoot[:]), hex.EncodeToString(m.KeyID[:]), hex.EncodeToString(m.ManifestHash[:])
}

func validateJournalIdentity(j *Journal, m Material) error {
	root, key, manifest := materialStrings(m)
	if j.AuthorityRoot != root || j.KeyID != key || j.KeyEpoch != m.KeyEpoch || j.ManifestHash != manifest {
		return fmt.Errorf("%w: local journal belongs to another key epoch", ErrAuthorityMismatch)
	}
	return nil
}

func sameAnchor(a, b AnchorState) bool { return a == b }

func validateLeaseIdentity(state AnchorState, m Material) error {
	root, key, manifest := materialStrings(m)
	if state.AuthorityRoot != root || state.KeyID != key || state.KeyEpoch != m.KeyEpoch || state.ManifestHash != manifest {
		return fmt.Errorf("%w: provider returned another key epoch", ErrAuthorityMismatch)
	}
	if _, err := decodeFixedHex("authorityId", state.AuthorityID, 16); err != nil {
		return err
	}
	if _, err := decodeFixedHex("head", state.Head, 32); err != nil {
		return err
	}
	if state.Generation == 0 {
		return fmt.Errorf("%w: zero generation", ErrAuthorityMismatch)
	}
	return nil
}

func firstUseJournal(m Material, state AnchorState) (*Journal, error) {
	if err := validateLeaseIdentity(state, m); err != nil {
		return nil, err
	}
	if state.Sequence != 0 || state.NextIndex != recovery.RecoveryFirst || state.Head != zeroHex(32) || (state.JournalDigest != "" && state.JournalDigest != zeroHex(32)) {
		return nil, fmt.Errorf("%w: provider did not return first-use state", ErrAuthorityMismatch)
	}
	root, key, manifest := materialStrings(m)
	return &Journal{
		Version: journalVersion, AuthorityRoot: root, AuthorityID: state.AuthorityID,
		KeyID: key, KeyEpoch: m.KeyEpoch, ManifestHash: manifest,
		Generation: state.Generation, NextIndex: recovery.RecoveryFirst, Head: zeroHex(32),
	}, nil
}

func validateHandover(current, returned AnchorState) error {
	if current.AuthorityRoot != returned.AuthorityRoot || current.KeyID != returned.KeyID || current.KeyEpoch != returned.KeyEpoch ||
		current.ManifestHash != returned.ManifestHash || current.Sequence != returned.Sequence || current.NextIndex != returned.NextIndex ||
		current.Head != returned.Head || current.JournalDigest != returned.JournalDigest || returned.Generation <= current.Generation {
		return fmt.Errorf("%w: invalid fenced handover state", ErrAuthorityMismatch)
	}
	if _, err := decodeFixedHex("authorityId", returned.AuthorityID, 16); err != nil {
		return err
	}
	return nil
}

func commitJournal(ctx context.Context, provider AuthorityProvider, lease Lease, expected AnchorState, journal *Journal, path string, afterAnchor FaultPoint, faults FaultInjector) (Lease, AnchorState, error) {
	next, err := journal.anchorState()
	if err != nil {
		return lease, expected, err
	}
	if err := writeUncertainMarker(path, expected, next, journal); err != nil {
		return lease, expected, fmt.Errorf("%w: cannot persist external commit intent: %v", ErrUncertainWrite, err)
	}
	if err := provider.Commit(ctx, lease, expected, next); err != nil {
		return lease, expected, fmt.Errorf("%w: external commit failed: %v", ErrUncertainWrite, err)
	}
	if err := hit(faults, afterAnchor); err != nil {
		return lease, expected, err
	}
	if err := writeJournal(path, journal); err != nil {
		return lease, expected, fmt.Errorf("%w: local journal commit failed: %v", ErrUncertainWrite, err)
	}
	if err := clearUncertainMarker(path); err != nil {
		return lease, expected, fmt.Errorf("%w: committed state but could not clear marker: %v", ErrUncertainWrite, err)
	}
	lease.State = next
	return lease, next, nil
}

func acquireAuthority(ctx context.Context, material Material, opts Options, existing *Journal) (*Journal, Lease, AnchorState, error) {
	root, key, manifest := materialStrings(material)
	request := AcquireRequest{AuthorityRoot: root, KeyID: key, KeyEpoch: material.KeyEpoch, ManifestHash: manifest,
		FirstUseEvidence: bytes.Clone(opts.FirstUseEvidence), HandoverEvidence: bytes.Clone(opts.HandoverEvidence)}
	defer clear(request.FirstUseEvidence)
	defer clear(request.HandoverEvidence)
	var local AnchorState
	if existing != nil {
		if err := validateJournalIdentity(existing, material); err != nil {
			return nil, Lease{}, AnchorState{}, err
		}
		var err error
		local, err = existing.anchorState()
		if err != nil {
			return nil, Lease{}, AnchorState{}, err
		}
		request.Local = &local
	} else if len(opts.FirstUseEvidence) == 0 {
		return nil, Lease{}, AnchorState{}, fmt.Errorf("first use requires authority-root evidence")
	}
	lease, err := opts.Authority.Acquire(ctx, request)
	if err != nil {
		return nil, lease, AnchorState{}, wrapAnchorError("acquire authority", err)
	}
	if len(lease.Token) == 0 {
		return nil, lease, AnchorState{}, fmt.Errorf("%w: empty lease token", ErrAuthorityMismatch)
	}
	if err := validateLeaseIdentity(lease.State, material); err != nil {
		return nil, lease, AnchorState{}, err
	}

	if existing == nil {
		journal, err := firstUseJournal(material, lease.State)
		if err != nil {
			return nil, lease, AnchorState{}, err
		}
		lease, anchored, err := commitJournal(ctx, opts.Authority, lease, lease.State, journal, opts.JournalPath, FaultAfterReservationAnchor /* first-use uncertainty uses the same fail-closed boundary */, nil)
		if err != nil {
			return nil, lease, AnchorState{}, err
		}
		return journal, lease, anchored, nil
	}
	if len(opts.HandoverEvidence) == 0 {
		if !sameAnchor(local, lease.State) {
			return nil, lease, AnchorState{}, fmt.Errorf("%w: stale, cloned, rolled-back, or missing local journal", ErrRollback)
		}
		return existing, lease, local, nil
	}
	if err := validateHandover(local, lease.State); err != nil {
		return nil, lease, AnchorState{}, err
	}
	existing.AuthorityID = lease.State.AuthorityID
	existing.Generation = lease.State.Generation
	lease, anchored, err := commitJournal(ctx, opts.Authority, lease, lease.State, existing, opts.JournalPath, FaultAfterReservationAnchor, nil)
	if err != nil {
		return nil, lease, AnchorState{}, err
	}
	return existing, lease, anchored, nil
}

func appendReservation(journal *Journal, message [32]byte) (*JournalRecord, error) {
	if journal.NextIndex >= recovery.RecoveryEnd {
		return nil, ErrExhausted
	}
	root, _ := decodeFixedHex("authorityRoot", journal.AuthorityRoot, 16)
	authorityID, _ := decodeFixedHex("authorityId", journal.AuthorityID, 16)
	key, _ := decodeFixedHex("keyId", journal.KeyID, 16)
	manifest, _ := decodeFixedHex("manifestHash", journal.ManifestHash, 32)
	previous, _ := decodeFixedHex("head", journal.Head, 32)
	index := journal.NextIndex

	contextWire := make([]byte, recovery.RecoveryContextSize)
	copy(contextWire[:16], []byte("PRAWNS/drctx/v1"))
	copy(contextWire[16:32], key)
	binary.BigEndian.PutUint32(contextWire[32:36], journal.KeyEpoch)
	binary.BigEndian.PutUint32(contextWire[36:40], index)
	copy(contextWire[40:72], message[:])
	contextDigest := sha256.Sum256(contextWire)

	event := make([]byte, recovery.ReservationEventSize)
	copy(event[:16], []byte("PRAWNS/drevt/v1"))
	copy(event[16:32], root)
	copy(event[32:48], authorityID)
	copy(event[48:64], key)
	binary.BigEndian.PutUint32(event[64:68], journal.KeyEpoch)
	binary.BigEndian.PutUint64(event[68:76], journal.Generation)
	binary.BigEndian.PutUint64(event[76:84], journal.Sequence+1)
	event[84] = 1
	binary.BigEndian.PutUint32(event[85:89], index)
	copy(event[89:121], contextDigest[:])
	copy(event[153:185], previous)
	eventHash := sha256.Sum256(event)

	snapshot := make([]byte, recovery.AuthoritySnapshotSize)
	copy(snapshot[:16], []byte("PRAWNS/drauth/v1"))
	copy(snapshot[16:32], root)
	copy(snapshot[32:48], authorityID)
	copy(snapshot[48:64], key)
	binary.BigEndian.PutUint32(snapshot[64:68], journal.KeyEpoch)
	copy(snapshot[68:100], manifest)
	binary.BigEndian.PutUint32(snapshot[100:104], recovery.RecoveryFirst)
	binary.BigEndian.PutUint32(snapshot[104:108], recovery.RecoveryCount)
	binary.BigEndian.PutUint64(snapshot[108:116], journal.Generation)
	binary.BigEndian.PutUint64(snapshot[116:124], journal.Sequence+1)
	binary.BigEndian.PutUint32(snapshot[124:128], index+1)
	copy(snapshot[128:160], eventHash[:])
	snapshot[160] = 1
	if index == recovery.RecoveryEnd-1 {
		snapshot[160] = 3
	}

	record := JournalRecord{Message: hex.EncodeToString(message[:]), Index: index, Context: contextWire, Event: event, Snapshot: snapshot}
	journal.Records = append(journal.Records, record)
	journal.Sequence++
	journal.NextIndex = index + 1
	journal.Head = hex.EncodeToString(eventHash[:])
	return &journal.Records[len(journal.Records)-1], nil
}

func findSigned(journal *Journal, message [32]byte) *JournalRecord {
	want := hex.EncodeToString(message[:])
	for i := len(journal.Records) - 1; i >= 0; i-- {
		if journal.Records[i].Message == want && len(journal.Records[i].Envelope) != 0 {
			return &journal.Records[i]
		}
	}
	return nil
}

func validateSignedRecord(plan *PreparedPlan, record *JournalRecord, verify func([]byte, []byte, []byte) bool) (*prawnsframe.Signed, error) {
	if record == nil || len(record.Signature) != prawnsframe.SignatureSize || !verify(plan.PublicKey[:], plan.Frame.Digest[:], record.Signature) {
		return nil, ErrCorruptEnvelope
	}
	signed, err := prawnsframe.Attach(plan.Frame, record.Signature)
	if err != nil || !bytes.Equal(signed.Raw, record.Envelope) || hex.EncodeToString(signed.Hash[:]) != record.TransactionHash {
		return nil, ErrCorruptEnvelope
	}
	return signed, nil
}

func clearLease(lease *Lease) {
	if lease == nil {
		return
	}
	clear(lease.Token)
	lease.Token = nil
}

func releaseAuthorityLease(provider AuthorityProvider, lease *Lease) error {
	if lease == nil || len(lease.Token) == 0 {
		clearLease(lease)
		return nil
	}
	defer clearLease(lease)
	releaseCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	return provider.Release(releaseCtx, *lease)
}

// Run validates the approved plan before touching authority state, obtains an
// externally fenced writer lease, re-exports an exact committed envelope when
// present, or durably reserves a fresh index before the only signer call.
func Run(ctx context.Context, material Material, plan *PreparedPlan, opts Options) (out Output, resultErr error) {
	if ctx == nil {
		return out, fmt.Errorf("nil context")
	}
	if err := ctx.Err(); err != nil {
		return out, err
	}
	if material.Set == nil && opts.Signer == nil {
		return out, fmt.Errorf("missing production PRAWNS recovery set")
	}
	if plan == nil || plan.Frame == nil {
		return out, fmt.Errorf("missing validated PQ recovery plan")
	}
	if opts.JournalPath == "" || opts.ExportPath == "" {
		return out, fmt.Errorf("journal and export paths are required")
	}
	if err := requireProvider(opts.Authority); err != nil {
		return out, err
	}
	if opts.Signer == nil {
		opts.Signer = productionSigner{}
	}
	if opts.Verify == nil {
		opts.Verify = verifier.Verify
	}

	lock, err := acquireLocalLock(opts.JournalPath)
	if err != nil {
		return out, err
	}
	defer func() {
		if releaseErr := lock.release(); resultErr == nil && releaseErr != nil {
			resultErr = releaseErr
		}
	}()
	if err := preflightExportSecurity(opts.ExportPath); err != nil {
		return out, err
	}
	if err := refuseUncertainMarker(opts.JournalPath); err != nil {
		return out, err
	}
	journal, err := loadJournal(opts.JournalPath)
	if err != nil {
		return out, err
	}
	journal, lease, anchored, err := acquireAuthority(ctx, material, opts, journal)
	if err != nil {
		_ = releaseAuthorityLease(opts.Authority, &lease)
		return out, err
	}
	defer func() {
		if releaseErr := releaseAuthorityLease(opts.Authority, &lease); resultErr == nil && releaseErr != nil {
			resultErr = fmt.Errorf("release authority lease: %w", releaseErr)
		}
	}()

	out.Sender, out.SigningHash = plan.Sender, plan.Frame.Digest
	if record := findSigned(journal, plan.Frame.Digest); record != nil {
		signed, err := validateSignedRecord(plan, record, opts.Verify)
		if err != nil {
			return out, err
		}
		if err := exportSigned(opts.ExportPath, signed.Raw, signed.Hash, opts.Faults); err != nil {
			return out, err
		}
		out.Envelope, out.TransactionHash, out.Index, out.Reexported = bytes.Clone(signed.Raw), signed.Hash, record.Index, true
		return out, nil
	}
	if err := hit(opts.Faults, FaultBeforeReservation); err != nil {
		return out, err
	}
	record, err := appendReservation(journal, plan.Frame.Digest)
	if err != nil {
		return out, err
	}
	lease, anchored, err = commitJournal(ctx, opts.Authority, lease, anchored, journal, opts.JournalPath, FaultAfterReservationAnchor, opts.Faults)
	if err != nil {
		return out, err
	}
	if err := hit(opts.Faults, FaultAfterReservationCommit); err != nil {
		return out, err
	}
	if err := hit(opts.Faults, FaultBeforeSigner); err != nil {
		return out, err
	}

	reservation := recovery.Reservation{Context: bytes.Clone(record.Context), Event: bytes.Clone(record.Event), Snapshot: bytes.Clone(record.Snapshot)}
	result, err := opts.Signer.Sign(ctx, material.Set, plan.Frame.Digest[:], reservation)
	if err != nil {
		return out, err
	}
	if result == nil {
		return out, fmt.Errorf("PRAWNS signer returned no result")
	}
	defer clear(result.Signature)
	if err := hit(opts.Faults, FaultAfterSigner); err != nil {
		return out, err
	}
	expectedContextDigest := sha256.Sum256(record.Context)
	if result.Index != record.Index || result.ContextDigest != expectedContextDigest || result.PublicKey != plan.PublicKey || len(result.Signature) != prawnsframe.SignatureSize || !opts.Verify(result.PublicKey[:], plan.Frame.Digest[:], result.Signature) {
		return out, fmt.Errorf("PRAWNS signer result failed local identity or signature verification")
	}
	signed, err := prawnsframe.Attach(plan.Frame, result.Signature)
	if err != nil {
		return out, err
	}
	record.Signature = bytes.Clone(result.Signature)
	record.Envelope = bytes.Clone(signed.Raw)
	record.TransactionHash = hex.EncodeToString(signed.Hash[:])
	lease, anchored, err = commitJournal(ctx, opts.Authority, lease, anchored, journal, opts.JournalPath, FaultAfterEnvelopeAnchor, opts.Faults)
	if err != nil {
		return out, err
	}
	_ = lease
	_ = anchored
	if err := hit(opts.Faults, FaultAfterEnvelopeCommit); err != nil {
		return out, err
	}
	if err := exportSigned(opts.ExportPath, signed.Raw, signed.Hash, opts.Faults); err != nil {
		return out, err
	}
	out.Envelope, out.TransactionHash, out.Index = bytes.Clone(signed.Raw), signed.Hash, record.Index
	return out, nil
}

func IsFailClosed(err error) bool {
	return errors.Is(err, ErrRollback) || errors.Is(err, ErrAuthorityMismatch) || errors.Is(err, ErrUncertainWrite)
}
