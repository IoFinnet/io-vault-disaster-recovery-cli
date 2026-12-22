// Copyright (C) 2021 io finnet group, inc.
// SPDX-License-Identifier: AGPL-3.0-or-later
// Full license text available in LICENSE file in repository root.

package recoverypipeline

import (
	"errors"
	"fmt"
	"strings"
	"testing"
)

var (
	sumA = strings.Repeat("a", 64)
	sumB = strings.Repeat("b", 64)
)

// manifestJSON renders a manifest of the given version shaped as the Virtual Signer writes it:
// v3 adds wrappedKek, v4 adds integrity.contentsVerified / contentsError.
func manifestJSON(version int, integrityExtra string) []byte {
	integrity := `"status": "degraded", "error": "ignored unless unavailable",
		"vaults": {"ok": 1, "on_candidate": 0, "missing_share": 0, "orphan": 1, "indeterminate": 0}`
	if integrityExtra != "" {
		integrity += ", " + integrityExtra
	}
	top := ""
	if version >= 3 {
		top = `"wrappedKek": {"parameter": "/example/kek", "current": "AQID"},`
	}
	return []byte(fmt.Sprintf(`{
		"formatVersion": %d,
		"createdAt": "2026-08-18T12:32:48.674153Z",
		"signerId": "signer-1",
		%s
		"integrity": {%s},
		"vaults": [
			{
				"vaultId": "vault-a",
				"integrity": "corrupt_share",
				"currentRequestId": "req-current",
				"files": [
					{
						"path": "dr/vault-a/signer-1/req.ecdsa.secp256k1.dr",
						"sha256": "%s",
						"bytes": 100,
						"envelope": {"formatVersion": 1, "vaultId": "vault-a", "requestId": "req-current", "algo": "ECDSA", "curve": "secp256k1"}
					},
					{
						"path": "dr/vault-a/signer-1/req.eddsa.ed25519.dr",
						"sha256": "%s",
						"bytes": 50,
						"problems": ["envelope-parse-failed"]
					},
					{
						"path": "dr/vault-a/signer-1/big.ecdsa.secp256k1.dr",
						"sha256": "",
						"bytes": 0,
						"problems": ["file-too-large"]
					}
				]
			},
			{"vaultId": "vault-b", "integrity": "orphan", "files": []}
		]
	}`, version, top, integrity, sumA, sumB))
}

func TestParseBundleManifest(t *testing.T) {
	const contents = `"contentsVerified": false, "contentsError": "verification timed out"`

	for _, version := range []int{2, 3, 4} {
		t.Run(fmt.Sprintf("valid v%d", version), func(t *testing.T) {
			m, err := parseBundleManifest(manifestJSON(version, contents))
			if err != nil {
				t.Fatal(err)
			}
			if m.FormatVersion != version || m.SignerID != "signer-1" || len(m.Vaults) != 2 {
				t.Fatalf("top-level: %+v", m)
			}
			a := m.Vaults[0]
			if a.VaultID != "vault-a" || a.CurrentRequestID != "req-current" || a.Integrity != "corrupt_share" || len(a.Files) != 3 {
				t.Fatalf("vault-a: %+v", a)
			}
			if a.Files[0].SHA256 != sumA || a.Files[0].Bytes != 100 || len(a.Files[0].Problems) != 0 {
				t.Fatalf("file 0: %+v", a.Files[0])
			}
			if len(a.Files[1].Problems) != 1 || a.Files[2].SHA256 != "" || a.Files[2].Problems[0] != "file-too-large" {
				t.Fatalf("problems: %+v", a.Files)
			}
			if m.Vaults[1].CurrentRequestID != "" || m.Vaults[1].Integrity != "orphan" {
				t.Fatalf("orphan: %+v", m.Vaults[1])
			}
			if m.Integrity.Status != "degraded" {
				t.Fatalf("integrity: %+v", m.Integrity)
			}
			// contentsError is a version 4 field: an earlier version carrying it is not read.
			wantContents := ""
			if version >= 4 {
				wantContents = "verification timed out"
			}
			if m.Integrity.ContentsError != wantContents {
				t.Fatalf("contentsError = %q, want %q", m.Integrity.ContentsError, wantContents)
			}
		})
	}

	t.Run("unsupported version", func(t *testing.T) {
		for _, tc := range []struct {
			name, raw, want string
		}{
			{"v1", `{"formatVersion":1,"signer":{"signerId":"s"},"vaults":[]}`, "format version 1 is older than this tool reads (2 to 4)"},
			{"v0", `{"formatVersion":0,"signerId":"s","vaults":[]}`, "format version 0 is older"},
			{"v5", `{"formatVersion":5,"signerId":"s","vaults":[]}`, "format version 5 is newer than this tool reads (2 to 4); use a newer recovery tool"},
			// A newer version is refused before its body is looked at.
			{"v5 with an unknown shape", `{"formatVersion":5,"vaults":{"x":1}}`, "format version 5 is newer"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				_, err := parseBundleManifest([]byte(tc.raw))
				if !errors.Is(err, errUnsupportedManifestVersion) || !strings.Contains(err.Error(), tc.want) {
					t.Fatalf("got %v, want errUnsupportedManifestVersion with %q", err, tc.want)
				}
			})
		}
	})

	t.Run("malformed", func(t *testing.T) {
		file := func(fields string) string {
			return `{"formatVersion":4,"signerId":"s","vaults":[{"vaultId":"v","files":[` + fields + `]}]}`
		}
		for _, tc := range []struct {
			name, raw, want string
		}{
			{"not JSON", `{not json`, "not valid JSON"},
			{"version absent", `{"signerId":"s","vaults":[]}`, "formatVersion is missing"},
			{"version not a number", `{"formatVersion":"two","signerId":"s","vaults":[]}`, "formatVersion is not an integer"},
			{"version fractional", `{"formatVersion":2.5,"signerId":"s","vaults":[]}`, "formatVersion is not an integer"},
			{"signerId absent", `{"formatVersion":4,"vaults":[]}`, "signerId is missing"},
			{"vaults absent", `{"formatVersion":4,"signerId":"s"}`, "vaults is missing"},
			{"vaults wrong type", `{"formatVersion":3,"signerId":"s","vaults":{}}`, "cannot unmarshal"},
			{"vaultId absent", `{"formatVersion":4,"signerId":"s","vaults":[{"files":[]}]}`, "vaults[0].vaultId is missing"},
			{"vault twice", `{"formatVersion":2,"signerId":"s","vaults":[{"vaultId":"v"},{"vaultId":"v"}]}`, "vault v is listed more than once"},
			{"path absent", file(`{"sha256":"` + sumA + `","bytes":1}`), "files[0].path is missing"},
			{"path twice", file(`{"path":"dr/a.dr","sha256":"` + sumA + `","bytes":1},{"path":"DR/A.dr","sha256":"` + sumB + `","bytes":1}`), "listed more than once"},
			{"negative size", file(`{"path":"dr/a.dr","sha256":"` + sumA + `","bytes":-1}`), "negative size"},
			{"short hash", file(`{"path":"dr/a.dr","sha256":"abc","bytes":1}`), "not 64 hex digits"},
			{"non-hex hash", file(`{"path":"dr/a.dr","sha256":"` + strings.Repeat("z", 64) + `","bytes":1}`), "not 64 hex digits"},
			{"bytes not a number", file(`{"path":"dr/a.dr","sha256":"` + sumA + `","bytes":"1"}`), "cannot unmarshal"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				_, err := parseBundleManifest([]byte(tc.raw))
				if !errors.Is(err, errMalformedManifest) || !strings.Contains(err.Error(), tc.want) {
					t.Fatalf("got %v, want errMalformedManifest with %q", err, tc.want)
				}
			})
		}
	})
}

func TestIntegrityWarnings(t *testing.T) {
	t.Run("healthy manifest", func(t *testing.T) {
		m := &bundleManifest{
			Integrity: manifestIntegrity{Status: "ok"},
			Vaults:    []manifestVault{{VaultID: "a", Integrity: "ok"}, {VaultID: "b", Integrity: "orphan"}, {VaultID: "c"}},
		}
		if w := integrityWarnings(m, "b.zip"); len(w) != 0 {
			t.Fatalf("got %v", w)
		}
		if w := integrityWarnings(nil, "b.zip"); len(w) != 0 {
			t.Fatalf("nil manifest: %v", w)
		}
	})

	t.Run("findings", func(t *testing.T) {
		m := &bundleManifest{
			Integrity: manifestIntegrity{Status: "degraded", ContentsError: "verification timed out"},
			Vaults: []manifestVault{
				{VaultID: "missing", Integrity: "missing_share"},
				{VaultID: "corrupt", Integrity: "corrupt_share"},
				{VaultID: "unknown", Integrity: "indeterminate"},
				{VaultID: "unchecked", Integrity: "unavailable"},
				{VaultID: "future", Integrity: "some_new_status"},
			},
		}
		warnings := integrityWarnings(m, "b.zip")
		want := []struct{ vault, text string }{
			{"", "could not verify that its live shares decrypt when this backup was made (verification timed out)"},
			{"missing", "integrity missing_share"},
			{"corrupt", "integrity corrupt_share"},
			{"unknown", "integrity indeterminate"},
			{"unchecked", "did not run for this vault"},
			{"future", `integrity "some_new_status"`},
		}
		if len(warnings) != len(want) {
			t.Fatalf("got %d warnings, want %d: %v", len(warnings), len(want), warnings)
		}
		for i, w := range warnings {
			if w.Code != WarningManifestIntegrity || w.SourceID != "b.zip" || w.VaultID != want[i].vault ||
				!strings.Contains(w.Message, want[i].text) {
				t.Fatalf("warning %d = %+v, want vault %q and %q", i, w, want[i].vault, want[i].text)
			}
		}
	})

	t.Run("check unavailable is reported once", func(t *testing.T) {
		m := &bundleManifest{
			Integrity: manifestIntegrity{Status: "unavailable", Error: "backend unreachable"},
			Vaults:    []manifestVault{{VaultID: "a", Integrity: "unavailable"}, {VaultID: "b", Integrity: "unavailable"}},
		}
		warnings := integrityWarnings(m, "b.zip")
		if len(warnings) != 1 || !strings.Contains(warnings[0].Message, "did not run when this backup was made (backend unreachable)") {
			t.Fatalf("got %v", warnings)
		}
	})
}

func TestDescribeProblems(t *testing.T) {
	got := describeProblems([]string{"data-not-base64", "some-future-label"})
	want := "data-not-base64 (its ciphertext is not valid base64), some-future-label"
	if got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
}
