// Copyright (C) 2021 io finnet group, inc.
// SPDX-License-Identifier: AGPL-3.0-or-later
// Full license text available in LICENSE file in repository root.

package pqrecovery

import (
	"context"
	"errors"
	"fmt"
)

var (
	ErrAuthorityRequired = errors.New("PQ recovery requires an external noncopyable authority provider")
	ErrAuthorityMismatch = errors.New("authority anchor and local journal disagree")
	ErrRollback          = errors.New("authority rejected a stale, cloned, rolled-back, or missing journal")
	ErrConcurrentWriter  = errors.New("another local PQ recovery writer holds the journal lock")
	ErrUncertainWrite    = errors.New("authority write outcome is uncertain; recovery is fenced until operator reconciliation")
	ErrExhausted         = errors.New("recovery index allocation is exhausted")
	ErrCorruptEnvelope   = errors.New("persisted signed envelope is corrupt")
)

// AnchorState is the public state an external, noncopyable authority anchors.
// JournalDigest commits the complete local journal, while the other fields make
// rollback and handover decisions inspectable without disclosing key packages.
type AnchorState struct {
	AuthorityRoot string `json:"authorityRoot"`
	AuthorityID   string `json:"authorityId"`
	KeyID         string `json:"keyId"`
	KeyEpoch      uint32 `json:"keyEpoch"`
	ManifestHash  string `json:"manifestHash"`
	Generation    uint64 `json:"generation"`
	Sequence      uint64 `json:"sequence"`
	NextIndex     uint32 `json:"nextIndex"`
	Head          string `json:"head"`
	JournalDigest string `json:"journalDigest"`
}

// AcquireRequest asks the provider to establish one exclusive fenced writer.
// Local is nil only on first use. FirstUseEvidence must then prove control of
// the immutable authority root. HandoverEvidence asks the provider to fence the
// previous generation and return a strictly newer one.
type AcquireRequest struct {
	AuthorityRoot    string       `json:"authorityRoot"`
	KeyID            string       `json:"keyId"`
	KeyEpoch         uint32       `json:"keyEpoch"`
	ManifestHash     string       `json:"manifestHash"`
	Local            *AnchorState `json:"local,omitempty"`
	FirstUseEvidence []byte       `json:"firstUseEvidence,omitempty"`
	HandoverEvidence []byte       `json:"handoverEvidence,omitempty"`
}

// Lease is an opaque exclusive fence plus the provider's current state. Token
// must be unforgeable and scoped to the key epoch; the provider validates it on
// every Commit and Release.
type Lease struct {
	Token []byte      `json:"token"`
	State AnchorState `json:"state"`
}

// AuthorityProvider is the required external safety boundary. Implementations
// MUST keep state outside the copyable recovery host, issue at most one live
// writer lease per key epoch, reject stale Local state, durably compare-and-set
// Commit, and fence old leases during an authenticated handover.
type AuthorityProvider interface {
	Acquire(context.Context, AcquireRequest) (Lease, error)
	Commit(context.Context, Lease, AnchorState, AnchorState) error
	Release(context.Context, Lease) error
}

func requireProvider(provider AuthorityProvider) error {
	if provider == nil {
		return ErrAuthorityRequired
	}
	return nil
}

func wrapAnchorError(operation string, err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return err
	}
	return fmt.Errorf("%s: %w: %v", operation, ErrRollback, err)
}
