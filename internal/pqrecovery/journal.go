// Copyright (C) 2021 io finnet group, inc.
// SPDX-License-Identifier: AGPL-3.0-or-later
// Full license text available in LICENSE file in repository root.

package pqrecovery

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/iofinnet/tss-lib/v4/tss/prawns/recovery"
)

const journalVersion = 1

// JournalRecord binds one permanently consumed recovery index to M. Envelope,
// TransactionHash and Signature are set together only after local verification.
type JournalRecord struct {
	Message         string `json:"message"`
	Index           uint32 `json:"index"`
	Context         []byte `json:"context"`
	Event           []byte `json:"event"`
	Snapshot        []byte `json:"snapshot"`
	Signature       []byte `json:"signature,omitempty"`
	Envelope        []byte `json:"envelope,omitempty"`
	TransactionHash string `json:"transactionHash,omitempty"`
}

// Journal is the copyable audit log. Its complete canonical JSON digest is
// anchored externally. A local journal by itself never proves freshness.
type Journal struct {
	Version       int             `json:"version"`
	AuthorityRoot string          `json:"authorityRoot"`
	AuthorityID   string          `json:"authorityId"`
	KeyID         string          `json:"keyId"`
	KeyEpoch      uint32          `json:"keyEpoch"`
	ManifestHash  string          `json:"manifestHash"`
	Generation    uint64          `json:"generation"`
	Sequence      uint64          `json:"sequence"`
	NextIndex     uint32          `json:"nextIndex"`
	Head          string          `json:"head"`
	Records       []JournalRecord `json:"records"`
}

func (j *Journal) bytes() ([]byte, error) {
	if err := j.validate(); err != nil {
		return nil, err
	}
	return json.Marshal(j)
}

func (j *Journal) digest() (string, error) {
	data, err := j.bytes()
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:]), nil
}

func decodeFixedHex(name, value string, size int) ([]byte, error) {
	if len(value) != size*2 {
		return nil, fmt.Errorf("%s must be %d-byte lowercase hex", name, size)
	}
	decoded, err := hex.DecodeString(value)
	if err != nil || hex.EncodeToString(decoded) != value {
		return nil, fmt.Errorf("%s must be %d-byte lowercase hex", name, size)
	}
	return decoded, nil
}

func (j *Journal) validate() error {
	if j == nil || j.Version != journalVersion {
		return fmt.Errorf("invalid PQ authority journal version")
	}
	if _, err := decodeFixedHex("authorityRoot", j.AuthorityRoot, 16); err != nil {
		return err
	}
	if _, err := decodeFixedHex("authorityId", j.AuthorityID, 16); err != nil {
		return err
	}
	if _, err := decodeFixedHex("keyId", j.KeyID, 16); err != nil {
		return err
	}
	if _, err := decodeFixedHex("manifestHash", j.ManifestHash, 32); err != nil {
		return err
	}
	if _, err := decodeFixedHex("head", j.Head, 32); err != nil {
		return err
	}
	if j.Generation == 0 || j.NextIndex < recovery.RecoveryFirst || j.NextIndex > recovery.RecoveryEnd {
		return fmt.Errorf("invalid PQ authority generation or next index")
	}
	if uint64(len(j.Records)) != j.Sequence {
		return fmt.Errorf("journal sequence does not equal reservation count")
	}
	var previous [32]byte
	for i := range j.Records {
		r := &j.Records[i]
		message, err := decodeFixedHex(fmt.Sprintf("records[%d].message", i), r.Message, 32)
		if err != nil {
			return err
		}
		if r.Index < recovery.RecoveryFirst || r.Index >= recovery.RecoveryEnd {
			return fmt.Errorf("records[%d].index is outside recovery allocation", i)
		}
		if i > 0 && r.Index <= j.Records[i-1].Index {
			return fmt.Errorf("journal indices are not strictly increasing")
		}
		if len(r.Context) != recovery.RecoveryContextSize || len(r.Event) != recovery.ReservationEventSize || len(r.Snapshot) != recovery.AuthoritySnapshotSize {
			return fmt.Errorf("records[%d] has invalid reservation wire sizes", i)
		}
		if !bytes.Equal(r.Context[40:72], message) {
			return fmt.Errorf("records[%d] context does not bind its message", i)
		}
		eventHash := sha256.Sum256(r.Event)
		if i > 0 && !bytes.Equal(r.Event[153:185], previous[:]) {
			return fmt.Errorf("records[%d] has a broken event chain", i)
		}
		if i == 0 && !allZero(r.Event[153:185]) {
			return fmt.Errorf("records[0] has a nonzero predecessor")
		}
		previous = eventHash
		signedParts := 0
		if len(r.Signature) != 0 {
			signedParts++
		}
		if len(r.Envelope) != 0 {
			signedParts++
		}
		if r.TransactionHash != "" {
			signedParts++
		}
		if signedParts != 0 && signedParts != 3 {
			return fmt.Errorf("records[%d] has a partial signed-envelope commit", i)
		}
		if len(r.Signature) != 0 && len(r.Signature) != 7740 {
			return fmt.Errorf("records[%d] has an invalid signature length", i)
		}
		if r.TransactionHash != "" {
			if _, err := decodeFixedHex(fmt.Sprintf("records[%d].transactionHash", i), r.TransactionHash, 32); err != nil {
				return err
			}
		}
	}
	if len(j.Records) == 0 {
		if j.Sequence != 0 || j.Head != zeroHex(32) || j.NextIndex != recovery.RecoveryFirst {
			return fmt.Errorf("empty journal has noninitial authority state")
		}
	} else {
		if j.Head != hex.EncodeToString(previous[:]) || j.NextIndex != j.Records[len(j.Records)-1].Index+1 {
			return fmt.Errorf("journal head or next index does not match its records")
		}
	}
	return nil
}

func zeroHex(size int) string { return string(bytes.Repeat([]byte{'0'}, size*2)) }

func allZero(data []byte) bool {
	var value byte
	for _, b := range data {
		value |= b
	}
	return value == 0
}

func (j *Journal) anchorState() (AnchorState, error) {
	digest, err := j.digest()
	if err != nil {
		return AnchorState{}, err
	}
	return AnchorState{
		AuthorityRoot: j.AuthorityRoot, AuthorityID: j.AuthorityID,
		KeyID: j.KeyID, KeyEpoch: j.KeyEpoch, ManifestHash: j.ManifestHash,
		Generation: j.Generation, Sequence: j.Sequence, NextIndex: j.NextIndex,
		Head: j.Head, JournalDigest: digest,
	}, nil
}

func loadJournal(path string) (*Journal, error) {
	_, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("inspect PQ authority journal: %w", err)
	}
	if err := validatePrivateFile(path, "PQ authority journal"); err != nil {
		return nil, err
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read PQ authority journal: %w", err)
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var journal Journal
	if err := dec.Decode(&journal); err != nil {
		return nil, fmt.Errorf("decode PQ authority journal: %w", err)
	}
	if err := dec.Decode(new(json.RawMessage)); err != io.EOF {
		return nil, fmt.Errorf("decode PQ authority journal: trailing data")
	}
	if err := journal.validate(); err != nil {
		return nil, fmt.Errorf("validate PQ authority journal: %w", err)
	}
	return &journal, nil
}

func privateAtomicWrite(path string, data []byte, beforePublish func() error, replace bool) error {
	dir := filepath.Dir(path)
	if err := validatePrivateDir(dir); err != nil {
		return err
	}
	tmp, err := createPrivateTemp(dir, ".prawns-tmp-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	ok := false
	defer func() {
		if !ok {
			_ = tmp.Close()
		}
	}()
	if _, err := tmp.Write(data); err != nil {
		return err
	}
	if err := tmp.Sync(); err != nil {
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	ok = true
	if err := validatePrivateFile(tmpName, "temporary recovery file"); err != nil {
		return err
	}
	if beforePublish != nil {
		if err := beforePublish(); err != nil {
			return err
		}
	}
	if replace {
		err = atomicReplace(tmpName, path)
	} else {
		err = atomicCreate(tmpName, path)
	}
	if err != nil {
		return err
	}
	if err := validatePrivateFile(path, "recovery state file"); err != nil {
		return err
	}
	return syncDirectory(dir)
}

func atomicWrite(path string, data []byte, beforeRename func() error) error {
	return privateAtomicWrite(path, data, beforeRename, true)
}

// SecureWriteNew durably publishes a new owner-only file and refuses to
// replace an existing path. It is shared by network-facing evidence writers so
// Unix modes and Windows owner-only ACLs follow the recovery file policy.
func SecureWriteNew(path string, data []byte) error {
	if path == "" {
		return fmt.Errorf("private output path is required")
	}
	if err := ensurePrivateDir(filepath.Dir(path)); err != nil {
		return err
	}
	return privateAtomicWrite(path, data, nil, false)
}

// SecureReplace durably replaces an existing owner-only regular file. The old
// file remains intact unless the atomic replacement succeeds.
func SecureReplace(path string, data []byte) error {
	if path == "" {
		return fmt.Errorf("private output path is required")
	}
	dir := filepath.Dir(path)
	if err := ensurePrivateDir(dir); err != nil {
		return err
	}
	if err := validatePrivateFile(path, "private output file"); err != nil {
		return err
	}
	return privateAtomicWrite(path, data, nil, true)
}

func uncertainMarkerPath(journalPath string) string { return journalPath + ".uncertain" }

func refuseUncertainMarker(journalPath string) error {
	path := uncertainMarkerPath(journalPath)
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("inspect uncertain-write marker: %w", err)
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("%w: invalid uncertain-write marker", ErrUncertainWrite)
	}
	if err := validatePrivateFile(path, "uncertain-write marker"); err != nil {
		return fmt.Errorf("%w: invalid uncertain-write marker: %v", ErrUncertainWrite, err)
	}
	return fmt.Errorf("%w: reconcile the external anchor and local journal before removing %s", ErrUncertainWrite, path)
}

func writeUncertainMarker(journalPath string, expected, next AnchorState, journal *Journal) error {
	journalBytes, err := journal.bytes()
	if err != nil {
		return err
	}
	data, err := json.Marshal(struct {
		Expected AnchorState     `json:"expected"`
		Next     AnchorState     `json:"next"`
		Journal  json.RawMessage `json:"journal"`
	}{Expected: expected, Next: next, Journal: journalBytes})
	if err != nil {
		return err
	}
	return atomicWrite(uncertainMarkerPath(journalPath), data, nil)
}

func clearUncertainMarker(journalPath string) error {
	if err := os.Remove(uncertainMarkerPath(journalPath)); err != nil {
		return err
	}
	return syncDirectory(filepath.Dir(journalPath))
}

func writeJournal(path string, journal *Journal) error {
	data, err := journal.bytes()
	if err != nil {
		return err
	}
	return atomicWrite(path, data, nil)
}

type localLock struct {
	path string
	file *os.File
}

func acquireLocalLock(journalPath string) (*localLock, error) {
	if err := ensurePrivateDir(filepath.Dir(journalPath)); err != nil {
		return nil, err
	}
	path := journalPath + ".lock"
	file, err := createPrivateExclusive(path)
	if errors.Is(err, os.ErrExist) {
		return nil, ErrConcurrentWriter
	}
	if err != nil {
		return nil, err
	}
	if _, err := fmt.Fprintf(file, "%d\n", os.Getpid()); err != nil {
		file.Close()
		os.Remove(path)
		return nil, err
	}
	if err := file.Sync(); err != nil {
		file.Close()
		os.Remove(path)
		return nil, err
	}
	return &localLock{path: path, file: file}, nil
}

func (l *localLock) release() error {
	if l == nil {
		return nil
	}
	closeErr := l.file.Close()
	removeErr := os.Remove(l.path)
	if closeErr != nil {
		return closeErr
	}
	return removeErr
}
