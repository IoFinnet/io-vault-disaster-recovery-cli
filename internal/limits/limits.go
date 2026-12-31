// Copyright (C) 2021 io finnet group, inc.
// SPDX-License-Identifier: AGPL-3.0-or-later
// Full license text available in LICENSE file in repository root.

// Package limits holds every size, count and depth limit the recovery tool applies to its
// inputs, in one place, and the helpers that check them before anything is allocated or
// decompressed. The README's "Input limits" section documents the same values; keep them in
// step.
//
// The limits are generous: each is far above what a real backup needs (the reasoning is next to
// each value), so they only stop inputs that are corrupt or built to exhaust memory or disk.
package limits

import (
	"errors"
	"fmt"
	"io"
	"os"

	"github.com/IoFinnet/io-vault-disaster-recovery-cli/internal/secret"
)

const (
	kiB = 1024
	miB = 1024 * kiB
	giB = 1024 * miB
)

// Sizes of single input files, checked before the file is read.
const (
	// MaxDRFileBytes caps a Virtual Signer .dr file. The Virtual Signer refuses to back up a
	// .dr file over 16 MiB (it records file-too-large instead); four times that leaves room
	// for future growth.
	MaxDRFileBytes = 64 * miB

	// MaxJSONBackupBytes caps a mnemonic-encrypted JSON backup (legacy or mobile v4/v5). Real
	// exports with many vaults are around 1 MiB.
	MaxJSONBackupBytes = 256 * miB

	// MaxManifestBytes caps a bundle's manifest.json once decompressed.
	MaxManifestBytes = 16 * miB

	// MaxPEMBytes caps an ML-KEM-768 private key PEM file. A real one is about 150 bytes.
	MaxPEMBytes = 64 * kiB

	// MaxCSVBytes caps an HD addresses CSV file.
	MaxCSVBytes = 64 * miB
)

// Limits across all inputs of one recovery.
const (
	// MaxTotalInputBytes caps the summed size of the input files as supplied, archives counted
	// at their size on disk (or as uploaded), checked before any archive is extracted. What an
	// archive expands to counts against the ZIP limits below instead.
	MaxTotalInputBytes = 4 * giB

	// MaxUploadBytes caps one browser UI request: the input files plus an HD addresses CSV,
	// a private key and the form fields.
	MaxUploadBytes = MaxTotalInputBytes + MaxCSVBytes + MaxPEMBytes + 1*miB
)

// ZIP archive limits, checked from the archive's directory before anything is extracted and
// enforced again while decompressing, since the directory's sizes may lie.
const (
	// MaxArchiveBytes caps a ZIP archive's on-disk size.
	MaxArchiveBytes = 2 * giB

	// MaxZipEntries caps the entries in one ZIP archive. A bundle holds one .dr file per vault,
	// reshare and algorithm, so this allows tens of thousands of vaults.
	MaxZipEntries = 100_000

	// MaxZipUncompressedBytes caps the bytes decompressed from one archive.
	MaxZipUncompressedBytes = 8 * giB

	// MaxCompressionRatio caps an entry's decompressed size relative to its compressed size.
	// Encrypted payloads and their base64 barely compress; 1000:1 is far beyond honest data.
	MaxCompressionRatio = 1000

	// MinEntryAllowanceBytes is what any entry may decompress to regardless of the ratio, so
	// tiny entries (an empty file, a short manifest) are never refused for their ratio.
	MinEntryAllowanceBytes = 1 * miB

	// Nested archives are refused: a .zip inside an archive is never read.
)

// Limits on decoded content.
const (
	// MaxJSONDepth caps the nesting depth of any JSON document the tool parses (files,
	// decrypted payloads, manifests). Real documents nest fewer than ten levels.
	MaxJSONDepth = 64

	// MaxInflatedShareBytes caps one compressed ("V2") legacy share once decompressed. A share
	// of a 60-party vault is a few hundred KiB.
	MaxInflatedShareBytes = 64 * miB

	// MaxCSVRows caps the address rows in an HD addresses CSV, which is also the number of
	// derivation paths derived.
	MaxCSVRows = 100_000

	// MaxDerivationPathDepth caps the indexes in one derivation path. BIP-32 stores the depth
	// in one byte.
	MaxDerivationPathDepth = 255
)

// ErrExceeded is wrapped by every limit error, so callers and tests can recognise one.
var ErrExceeded = errors.New("input limit exceeded")

// Exceeded returns the error for what being over limit, which is in bytes unless unit says
// otherwise. The README's "Input limits" section lists every limit.
func Exceeded(what string, limit int64, unit string) error {
	value := FormatBytes(limit)
	if unit != "" {
		value = fmt.Sprintf("%d %s", limit, unit)
	}
	return fmt.Errorf("%w: %s is over the %s limit (see Input limits in the README)", ErrExceeded, what, value)
}

// FormatBytes renders a byte count as the README does: GiB, MiB or KiB when exact, else bytes.
func FormatBytes(n int64) string {
	switch {
	case n >= giB && n%giB == 0:
		return fmt.Sprintf("%d GiB", n/giB)
	case n >= miB && n%miB == 0:
		return fmt.Sprintf("%d MiB", n/miB)
	case n >= kiB && n%kiB == 0:
		return fmt.Sprintf("%d KiB", n/kiB)
	}
	return fmt.Sprintf("%d bytes", n)
}

// CheckTotalInputBytes refuses inputs whose sizes add up to more than MaxTotalInputBytes. The
// caller sums the files as the user supplied them, archives at their size on disk, before it
// extracts any archive.
func CheckTotalInputBytes(total int64) error {
	if total > MaxTotalInputBytes {
		return Exceeded("the total size of the input files", MaxTotalInputBytes, "")
	}
	return nil
}

// ReadFile reads the file at path, refusing it without reading when it is larger than limit
// bytes. what names the file in the error (for example "backup file `a.json`").
func ReadFile(path string, limit int64, what string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	if info, err := f.Stat(); err == nil && info.Mode().IsRegular() && info.Size() > limit {
		return nil, Exceeded(what, limit, "")
	}
	return ReadAll(f, limit, what)
}

// ReadAll reads r to the end, refusing it once more than limit bytes have been read.
func ReadAll(r io.Reader, limit int64, what string) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, Exceeded(what, limit, "")
	}
	return data, nil
}

// ReadFileSecret is ReadFile for a file that holds secret data; see ReadAllSecret.
func ReadFileSecret(path string, limit int64, what string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	if info, err := f.Stat(); err == nil && info.Mode().IsRegular() && info.Size() > limit {
		return nil, Exceeded(what, limit, "")
	}
	return ReadAllSecret(f, limit, what)
}

// ReadAllSecret is ReadAll for secret data. io.ReadAll grows its buffer by copying and leaves
// every outgrown buffer behind uncleared; this one clears each buffer it outgrows, and clears
// what it read when it returns an error, so the returned slice is the only copy left. The caller
// clears that.
func ReadAllSecret(r io.Reader, limit int64, what string) ([]byte, error) {
	buf := make([]byte, 0, min(512, limit+1))
	for {
		if len(buf) == cap(buf) {
			if int64(len(buf)) > limit {
				secret.Wipe(buf)
				return nil, Exceeded(what, limit, "")
			}
			grown := make([]byte, len(buf), min(2*int64(cap(buf)), limit+1))
			copy(grown, buf)
			secret.Wipe(buf)
			buf = grown
		}
		n, err := r.Read(buf[len(buf):cap(buf)])
		buf = buf[:len(buf)+n]
		if err == io.EOF {
			return buf, nil
		}
		if err != nil {
			secret.Wipe(buf[:cap(buf)])
			return nil, err
		}
	}
}

// CheckJSONDepth refuses a JSON document nested deeper than MaxJSONDepth. It scans the bytes
// without decoding them, so it is cheap to run before json.Unmarshal; it does not validate the
// document (the decoder does that).
func CheckJSONDepth(raw []byte, what string) error {
	depth := 0
	inString, escaped := false, false
	for _, c := range raw {
		if inString {
			switch {
			case escaped:
				escaped = false
			case c == '\\':
				escaped = true
			case c == '"':
				inString = false
			}
			continue
		}
		switch c {
		case '"':
			inString = true
		case '{', '[':
			depth++
			if depth > MaxJSONDepth {
				return Exceeded(what+" JSON nesting depth", MaxJSONDepth, "levels")
			}
		case '}', ']':
			depth--
		}
	}
	return nil
}

// EntryReadLimit is the most bytes a ZIP entry with the given compressed size may decompress
// to under MaxCompressionRatio, never less than MinEntryAllowanceBytes.
func EntryReadLimit(compressedSize uint64) int64 {
	if compressedSize > uint64(MaxZipUncompressedBytes/MaxCompressionRatio) {
		return MaxZipUncompressedBytes
	}
	return max(int64(compressedSize)*MaxCompressionRatio, MinEntryAllowanceBytes)
}
