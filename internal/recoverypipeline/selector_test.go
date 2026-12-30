// Copyright (C) 2021 io finnet group, inc.
// SPDX-License-Identifier: AGPL-3.0-or-later
// Full license text available in LICENSE file in repository root.

package recoverypipeline

import (
	"errors"
	"strings"
	"testing"

	ecdsa_keygen "github.com/iofinnet/tss-lib/v3/tss/ecdsa/keygen"
	eddsa_keygen "github.com/iofinnet/tss-lib/v3/tss/schnorr/keygen"
)

func TestHasQuorum(t *testing.T) {
	t.Run("threshold met with .dr shares alone", func(t *testing.T) {
		entry := &drVaultShares{threshold: 2, ecdsa: make([]*ecdsa_keygen.LocalPartySaveData, 2)}
		if !hasQuorum(entry, 0, 0) {
			t.Fatal("should be viable")
		}
	})
	t.Run("threshold not met", func(t *testing.T) {
		entry := &drVaultShares{threshold: 2, ecdsa: make([]*ecdsa_keygen.LocalPartySaveData, 1)}
		if hasQuorum(entry, 0, 0) {
			t.Fatal("should not be viable")
		}
	})
	t.Run("threshold met with extra shares from JSON path", func(t *testing.T) {
		entry := &drVaultShares{threshold: 2, ecdsa: make([]*ecdsa_keygen.LocalPartySaveData, 1)}
		if !hasQuorum(entry, 1, 0) {
			t.Fatal("should be viable with extra ECDSA")
		}
	})
	t.Run("EdDSA present but below threshold", func(t *testing.T) {
		entry := &drVaultShares{
			threshold: 2,
			ecdsa:     make([]*ecdsa_keygen.LocalPartySaveData, 2),
			eddsa:     make([]*eddsa_keygen.LocalPartySaveData, 1),
			hasEdDSA:  true,
		}
		if hasQuorum(entry, 0, 0) {
			t.Fatal("EdDSA below threshold should not be viable")
		}
	})
	t.Run("EdDSA absent is fine", func(t *testing.T) {
		entry := &drVaultShares{threshold: 2, ecdsa: make([]*ecdsa_keygen.LocalPartySaveData, 2)}
		if !hasQuorum(entry, 0, 0) {
			t.Fatal("no EdDSA means only ECDSA matters")
		}
	})
	t.Run("threshold zero is not viable", func(t *testing.T) {
		entry := &drVaultShares{threshold: 0, ecdsa: make([]*ecdsa_keygen.LocalPartySaveData, 5)}
		if hasQuorum(entry, 0, 0) {
			t.Fatal("threshold 0 should never be viable")
		}
	})
}

func TestChainHead(t *testing.T) {
	t.Run("single entry", func(t *testing.T) {
		c := drReshareChain{"req-1": {}}
		ordered, roots := chainHead(c)
		if len(roots) != 1 || roots[0] != "req-1" {
			t.Fatalf("roots = %v, want [req-1]", roots)
		}
		if len(ordered) != 1 || ordered[0] != "req-1" {
			t.Fatalf("ordered = %v, want [req-1]", ordered)
		}
	})

	t.Run("linear chain of 3", func(t *testing.T) {
		c := drReshareChain{
			"req-1": {},
			"req-2": {previousRequestId: "req-1"},
			"req-3": {previousRequestId: "req-2"},
		}
		ordered, roots := chainHead(c)
		if len(roots) != 1 || roots[0] != "req-3" {
			t.Fatalf("roots = %v, want [req-3]", roots)
		}
		if len(ordered) != 3 || ordered[0] != "req-3" || ordered[1] != "req-2" || ordered[2] != "req-1" {
			t.Fatalf("ordered = %v, want [req-3 req-2 req-1]", ordered)
		}
	})

	t.Run("disconnected roots", func(t *testing.T) {
		c := drReshareChain{
			"branch-a": {},
			"branch-b": {},
		}
		_, roots := chainHead(c)
		if len(roots) != 2 {
			t.Fatalf("roots = %v, want 2 roots", roots)
		}
	})

	t.Run("cycle detection", func(t *testing.T) {
		c := drReshareChain{
			"req-1": {previousRequestId: "req-2"},
			"req-2": {previousRequestId: "req-1"},
		}
		ordered, roots := chainHead(c)
		if len(roots) != 2 {
			t.Fatalf("cycle should produce all nodes as roots, got %v", roots)
		}
		if len(ordered) != 2 {
			t.Fatalf("ordered should visit both nodes, got %v", ordered)
		}
	})

	t.Run("dangling previousRequestId", func(t *testing.T) {
		c := drReshareChain{
			"req-2": {previousRequestId: "req-1"},
		}
		ordered, roots := chainHead(c)
		if len(roots) != 1 || roots[0] != "req-2" {
			t.Fatalf("roots = %v, want [req-2]", roots)
		}
		if len(ordered) != 1 || ordered[0] != "req-2" {
			t.Fatalf("ordered = %v, want [req-2] (dangling ref stopped)", ordered)
		}
	})
}

func TestDRReshareChain_Pick(t *testing.T) {
	t.Run("single reshare, viable", func(t *testing.T) {
		c := drReshareChain{
			"req-1": {threshold: 2, ecdsa: make([]*ecdsa_keygen.LocalPartySaveData, 2)},
		}
		got, warns, err := c.pick("", "", jsonContribution{})
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if got != "req-1" {
			t.Fatalf("got %q, want req-1", got)
		}
		if len(warns) != 0 {
			t.Fatalf("unexpected warnings: %v", warns)
		}
	})

	t.Run("linear chain, head viable", func(t *testing.T) {
		c := drReshareChain{
			"req-1": {threshold: 2, ecdsa: make([]*ecdsa_keygen.LocalPartySaveData, 2)},
			"req-2": {threshold: 2, ecdsa: make([]*ecdsa_keygen.LocalPartySaveData, 2), previousRequestId: "req-1"},
		}
		got, _, err := c.pick("", "", jsonContribution{})
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if got != "req-2" {
			t.Fatalf("got %q, want req-2", got)
		}
	})

	t.Run("linear chain, head not viable, older is", func(t *testing.T) {
		c := drReshareChain{
			"req-1": {threshold: 2, ecdsa: make([]*ecdsa_keygen.LocalPartySaveData, 2)},
			"req-2": {threshold: 2, ecdsa: make([]*ecdsa_keygen.LocalPartySaveData, 1), previousRequestId: "req-1"},
		}
		got, warns, err := c.pick("", "", jsonContribution{})
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if got != "req-1" {
			t.Fatalf("got %q, want req-1 (fallback)", got)
		}
		if len(warns) == 0 {
			t.Fatal("expected a fallback warning")
		}
		if warns[0].Code != WarningReshareFallback {
			t.Fatalf("warning code = %q, want %q", warns[0].Code, WarningReshareFallback)
		}
	})

	t.Run("no viable reshare", func(t *testing.T) {
		c := drReshareChain{
			"req-1": {threshold: 3, ecdsa: make([]*ecdsa_keygen.LocalPartySaveData, 1)},
		}
		_, _, err := c.pick("", "", jsonContribution{})
		if err == nil {
			t.Fatal("expected error when nothing is viable")
		}
	})

	t.Run("override bypasses chain walk", func(t *testing.T) {
		c := drReshareChain{
			"req-1": {threshold: 2, ecdsa: make([]*ecdsa_keygen.LocalPartySaveData, 1)},
			"req-2": {threshold: 2, ecdsa: make([]*ecdsa_keygen.LocalPartySaveData, 2), previousRequestId: "req-1"},
		}
		got, _, err := c.pick("req-1", "", jsonContribution{})
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if got != "req-1" {
			t.Fatalf("override should pick req-1, got %q", got)
		}
	})

	t.Run("override not in chain returns empty", func(t *testing.T) {
		c := drReshareChain{
			"req-1": {threshold: 2, ecdsa: make([]*ecdsa_keygen.LocalPartySaveData, 2)},
		}
		got, _, err := c.pick("req-missing", "", jsonContribution{})
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if got != "" {
			t.Fatalf("override not in chain should return empty, got %q", got)
		}
	})

	// The manifest is not signed: when the .dr links order the reshares, the newest viable one is
	// chosen whatever the manifest names, and a warning says when the two disagree.
	t.Run("manifest hint agrees with the chain", func(t *testing.T) {
		c := drReshareChain{
			"req-1": {threshold: 2, ecdsa: make([]*ecdsa_keygen.LocalPartySaveData, 2)},
			"req-2": {threshold: 2, ecdsa: make([]*ecdsa_keygen.LocalPartySaveData, 2), previousRequestId: "req-1"},
		}
		got, warns, err := c.pick("", "req-2", jsonContribution{})
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if got != "req-2" || len(warns) != 0 {
			t.Fatalf("got %q with warnings %v, want req-2 and none", got, warns)
		}
	})

	t.Run("manifest hint names an older viable reshare: newest chosen, warned", func(t *testing.T) {
		c := drReshareChain{
			"req-1": {threshold: 2, ecdsa: make([]*ecdsa_keygen.LocalPartySaveData, 2)},
			"req-2": {threshold: 2, ecdsa: make([]*ecdsa_keygen.LocalPartySaveData, 2), previousRequestId: "req-1"},
		}
		got, warns, err := c.pick("", "req-1", jsonContribution{})
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if got != "req-2" {
			t.Fatalf("got %q, want req-2 from the chain, not the manifest's req-1", got)
		}
		if len(warns) != 1 || warns[0].Code != WarningReshareManifestDisagrees {
			t.Fatalf("want one %s warning, got %v", WarningReshareManifestDisagrees, warns)
		}
	})

	t.Run("manifest hint not viable falls through to chain walk", func(t *testing.T) {
		c := drReshareChain{
			"req-1": {threshold: 2, ecdsa: make([]*ecdsa_keygen.LocalPartySaveData, 2)},
			"req-2": {threshold: 2, ecdsa: make([]*ecdsa_keygen.LocalPartySaveData, 1), previousRequestId: "req-1"},
		}
		got, warns, err := c.pick("", "req-2", jsonContribution{})
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if got != "req-1" {
			t.Fatalf("should fall back to viable req-1, got %q", got)
		}
		if !hasCode(warns, WarningReshareFallback) || !hasCode(warns, WarningReshareManifestDisagrees) {
			t.Fatalf("want fallback and manifest warnings, got %v", warns)
		}
	})

	// Rounds the .dr links do not connect cannot be ordered from the files. The manifest is not
	// signed, so whichever round it names, two rounds with enough shares fail the selection: the
	// error names both and mentions the manifest's round only as a hint.
	t.Run("unlinked rounds both viable: ambiguous whatever the manifest names", func(t *testing.T) {
		c := drReshareChain{
			"round-a": {threshold: 2, ecdsa: make([]*ecdsa_keygen.LocalPartySaveData, 2)},
			"round-b": {threshold: 2, ecdsa: make([]*ecdsa_keygen.LocalPartySaveData, 2)},
		}
		for _, hint := range []string{"round-a", "round-b"} {
			got, warns, err := c.pick("", hint, jsonContribution{})
			if !errors.Is(err, ErrAmbiguousRootRequestID) {
				t.Fatalf("hint %s: want ErrAmbiguousRootRequestID, got %q, %v", hint, got, err)
			}
			if !strings.Contains(err.Error(), "(candidates: round-a, round-b)") {
				t.Fatalf("hint %s: error should name both rounds: %v", hint, err)
			}
			if !strings.Contains(err.Error(), "the bundle manifest suggests "+hint) {
				t.Fatalf("hint %s: error should name the manifest's round as a hint: %v", hint, err)
			}
			if !hasCode(warns, WarningReshareAmbiguousRoot) {
				t.Fatalf("hint %s: want %s warning, got %v", hint, WarningReshareAmbiguousRoot, warns)
			}
		}

		_, _, err := c.pick("", "", jsonContribution{})
		if !errors.Is(err, ErrAmbiguousRootRequestID) || strings.Contains(err.Error(), "manifest") {
			t.Fatalf("without a manifest: want an ambiguity error with no manifest hint, got %v", err)
		}
		_, _, err = c.pick("", "round-unknown", jsonContribution{})
		if !errors.Is(err, ErrAmbiguousRootRequestID) || strings.Contains(err.Error(), "round-unknown") {
			t.Fatalf("manifest naming neither round: want no hint, got %v", err)
		}
	})

	t.Run("unlinked rounds both viable: -request-id picks either", func(t *testing.T) {
		c := drReshareChain{
			"round-a": {threshold: 2, ecdsa: make([]*ecdsa_keygen.LocalPartySaveData, 2)},
			"round-b": {threshold: 2, ecdsa: make([]*ecdsa_keygen.LocalPartySaveData, 2)},
		}
		for _, override := range []string{"round-a", "round-b"} {
			for _, hint := range []string{"", "round-a", "round-b"} {
				got, _, err := c.pick(override, hint, jsonContribution{})
				if err != nil || got != override {
					t.Fatalf("override %s, hint %q: got %q, %v", override, hint, got, err)
				}
			}
		}
	})

	t.Run("unlinked rounds, one viable: it is used, warned when the manifest names another", func(t *testing.T) {
		c := drReshareChain{
			"round-a": {threshold: 2, ecdsa: make([]*ecdsa_keygen.LocalPartySaveData, 1)},
			"round-b": {threshold: 2, ecdsa: make([]*ecdsa_keygen.LocalPartySaveData, 2)},
		}
		for _, tc := range []struct {
			hint     string
			disagree bool
		}{{"round-b", false}, {"", false}, {"round-a", true}} {
			got, warns, err := c.pick("", tc.hint, jsonContribution{})
			if err != nil || got != "round-b" {
				t.Fatalf("hint %q: got %q, %v; want round-b", tc.hint, got, err)
			}
			if hasCode(warns, WarningReshareManifestDisagrees) != tc.disagree || len(warns) > 1 {
				t.Fatalf("hint %q: unexpected warnings %v", tc.hint, warns)
			}
		}
	})

	t.Run("unlinked branches: each offers its newest viable reshare", func(t *testing.T) {
		// Branch a's newest reshare is short, its older one is viable; branch b is viable.
		c := drReshareChain{
			"a-old": {threshold: 2, ecdsa: make([]*ecdsa_keygen.LocalPartySaveData, 2)},
			"a-new": {threshold: 2, ecdsa: make([]*ecdsa_keygen.LocalPartySaveData, 1), previousRequestId: "a-old"},
			"b":     {threshold: 2, ecdsa: make([]*ecdsa_keygen.LocalPartySaveData, 2)},
		}
		_, _, err := c.pick("", "b", jsonContribution{})
		if !errors.Is(err, ErrAmbiguousRootRequestID) || !strings.Contains(err.Error(), "(candidates: a-old, b)") {
			t.Fatalf("want ambiguity between a-old and b, got %v", err)
		}

		// With branch b short too, a-old is the only reshare with enough shares.
		c["b"].ecdsa = make([]*ecdsa_keygen.LocalPartySaveData, 1)
		got, warns, err := c.pick("", "b", jsonContribution{})
		if err != nil || got != "a-old" {
			t.Fatalf("got %q, %v; want a-old", got, err)
		}
		if !hasCode(warns, WarningReshareManifestDisagrees) {
			t.Fatalf("want %s warning, got %v", WarningReshareManifestDisagrees, warns)
		}
	})

	t.Run("unlinked rounds, none viable: not enough shares", func(t *testing.T) {
		c := drReshareChain{
			"round-a": {threshold: 2, ecdsa: make([]*ecdsa_keygen.LocalPartySaveData, 1)},
			"round-b": {threshold: 2, ecdsa: make([]*ecdsa_keygen.LocalPartySaveData, 1)},
		}
		_, _, err := c.pick("", "round-b", jsonContribution{})
		if err == nil || errors.Is(err, ErrAmbiguousRootRequestID) || !strings.Contains(err.Error(), "not enough shares") {
			t.Fatalf("want a not-enough-shares error, got %v", err)
		}
	})

	t.Run("cycle: two viable reshares are ambiguous", func(t *testing.T) {
		c := drReshareChain{
			"req-1": {threshold: 2, ecdsa: make([]*ecdsa_keygen.LocalPartySaveData, 2), previousRequestId: "req-2"},
			"req-2": {threshold: 2, ecdsa: make([]*ecdsa_keygen.LocalPartySaveData, 2), previousRequestId: "req-1"},
		}
		_, _, err := c.pick("", "req-2", jsonContribution{})
		if !errors.Is(err, ErrAmbiguousRootRequestID) || !strings.Contains(err.Error(), "(candidates: req-1, req-2)") {
			t.Fatalf("want ambiguity between req-1 and req-2, got %v", err)
		}
	})

	t.Run("JSON path shares make older reshare viable", func(t *testing.T) {
		c := drReshareChain{
			"req-1": {threshold: 2, ecdsa: make([]*ecdsa_keygen.LocalPartySaveData, 1)},
			"req-2": {threshold: 2, ecdsa: make([]*ecdsa_keygen.LocalPartySaveData, 1), previousRequestId: "req-1"},
		}
		got, _, err := c.pick("", "", jsonContribution{RequestID: "req-1", ECDSA: 1})
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if got != "req-1" {
			t.Fatalf("JSON extras should make req-1 viable, got %q", got)
		}
	})

	t.Run("JSON path alone has quorum at different reshare: skip .dr", func(t *testing.T) {
		c := drReshareChain{
			"req-2": {threshold: 2, ecdsa: make([]*ecdsa_keygen.LocalPartySaveData, 1)},
		}
		got, _, err := c.pick("", "", jsonContribution{RequestID: "req-1", ECDSA: 2})
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if got != "" {
			t.Fatalf("should skip .dr when JSON alone has quorum at different reshare, got %q", got)
		}
	})

	t.Run("JSON ECDSA meets threshold but EdDSA does not: do not skip .dr", func(t *testing.T) {
		c := drReshareChain{
			"req-2": {threshold: 2, ecdsa: make([]*ecdsa_keygen.LocalPartySaveData, 2), hasEdDSA: true,
				eddsa: make([]*eddsa_keygen.LocalPartySaveData, 2)},
		}
		got, _, err := c.pick("", "", jsonContribution{RequestID: "req-1", ECDSA: 2, EdDSA: 1})
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if got != "req-2" {
			t.Fatalf("should not skip .dr when JSON EdDSA is below threshold, got %q", got)
		}
	})

	t.Run("disconnected roots: error", func(t *testing.T) {
		c := drReshareChain{
			"branch-a": {threshold: 2, ecdsa: make([]*ecdsa_keygen.LocalPartySaveData, 2)},
			"branch-b": {threshold: 2, ecdsa: make([]*ecdsa_keygen.LocalPartySaveData, 2)},
		}
		_, warns, err := c.pick("", "", jsonContribution{})
		if err == nil {
			t.Fatal("expected error for ambiguous roots")
		}
		if !errors.Is(err, ErrAmbiguousRootRequestID) {
			t.Fatalf("error should wrap ErrAmbiguousRootRequestID, got: %v", err)
		}
		if len(warns) == 0 || warns[0].Code != WarningReshareAmbiguousRoot {
			t.Fatalf("expected ambiguous root warning, got %v", warns)
		}
	})
}

func TestDRReshareChain_PickForListing(t *testing.T) {
	t.Run("picks head of chain", func(t *testing.T) {
		c := drReshareChain{
			"req-1": {threshold: 2, ecdsa: make([]*ecdsa_keygen.LocalPartySaveData, 1)},
			"req-2": {threshold: 2, ecdsa: make([]*ecdsa_keygen.LocalPartySaveData, 1), previousRequestId: "req-1"},
		}
		got := c.pickForListing()
		if got != "req-2" {
			t.Fatalf("got %q, want req-2", got)
		}
	})

	t.Run("empty chain returns empty", func(t *testing.T) {
		c := drReshareChain{}
		if got := c.pickForListing(); got != "" {
			t.Fatalf("got %q, want empty", got)
		}
	})

	t.Run("disconnected roots: picks lex-max", func(t *testing.T) {
		c := drReshareChain{
			"aaa": {threshold: 2},
			"zzz": {threshold: 2},
		}
		got := c.pickForListing()
		if got != "zzz" {
			t.Fatalf("got %q, want zzz (lex-max)", got)
		}
	})

	t.Run("not viable is fine for listing", func(t *testing.T) {
		c := drReshareChain{
			"req-1": {threshold: 3, ecdsa: make([]*ecdsa_keygen.LocalPartySaveData, 1)},
		}
		got := c.pickForListing()
		if got != "req-1" {
			t.Fatalf("listing should still return something, got %q", got)
		}
	})
}

func TestPick_SignerInJSONAndDrCountsOnce(t *testing.T) {
	c := drReshareChain{
		"req-1": {threshold: 2, ecdsa: []*ecdsa_keygen.LocalPartySaveData{ecdsaShare(1, 10), ecdsaShare(2, 20)}},
		"req-2": {threshold: 2, previousRequestId: "req-1",
			ecdsa: []*ecdsa_keygen.LocalPartySaveData{ecdsaShare(7, 70)}},
	}
	// The JSON path holds the same signer as req-2's only .dr share.
	json := jsonContribution{RequestID: "req-2", ECDSA: 1, ECDSAShareIDs: map[string]bool{"7": true}}

	got, _, err := c.pick("", "", json)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if got != "req-1" {
		t.Errorf("want fallback to req-1, got %q", got)
	}
}
