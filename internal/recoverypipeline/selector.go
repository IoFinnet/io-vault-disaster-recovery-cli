// Copyright (C) 2021 io finnet group, inc.
// SPDX-License-Identifier: AGPL-3.0-or-later
// Full license text available in LICENSE file in repository root.
package recoverypipeline

import (
	"fmt"
	"sort"
	"strings"
)

// pick selects which reshare to recover from this chain. Returns "" with no error
// when .dr shares should be skipped for this vault (override didn't match, or the
// JSON path alone has quorum at a different reshare).
func (c drReshareChain) pick(override, manifestHint string, json jsonContribution) (string, []Warning, error) {
	if len(c) == 0 {
		return "", nil, nil
	}

	// Explicit override.
	if override != "" {
		if _, ok := c[override]; !ok {
			return "", nil, nil
		}
		return override, nil, nil
	}

	// JSON path alone has quorum at a reshare not in this chain — skip .dr.
	if json.RequestID != "" && json.ECDSA > 0 {
		if _, inChain := c[json.RequestID]; !inChain {
			if entry := c[chainHeadID(c)]; entry != nil && entry.threshold > 0 &&
				json.ECDSA >= entry.threshold &&
				(!entry.hasEdDSA || json.EdDSA >= entry.threshold) {
				return "", nil, nil
			}
		}
	}

	// The .dr files' previousRequestId links order the reshares. When they lead back to a single
	// newest reshare, the newest one with enough shares is chosen from them alone: the bundle
	// manifest's currentRequestId is not signed, so it never decides, and a warning says so when
	// it names another reshare. When the links cannot order the reshares (more than one has
	// nothing pointing to it, as with rounds whose files carry no link, or they form a cycle),
	// the manifest is the only information left: a reshare it names that has enough shares is
	// used, and otherwise the selection fails and asks for -request-id. Either way the recovered
	// key is then checked against the public key in every share used.
	ordered, roots := chainHead(c)

	var warnings []Warning
	if len(roots) > 1 {
		if manifestHint != "" {
			if entry, ok := c[manifestHint]; ok {
				extra, _ := jsonExtras(manifestHint, entry, json)
				if hasQuorum(entry, extra.ECDSA, extra.EdDSA) {
					return manifestHint, nil, nil
				}
			}
		}
		sort.Strings(roots)
		warnings = append(warnings, Warning{
			Code:    WarningReshareAmbiguousRoot,
			Message: fmt.Sprintf("found %d disconnected roots in previousRequestId chain (candidates: %s)", len(roots), strings.Join(roots, ", ")),
		})
		return "", warnings, fmt.Errorf("%w (candidates: %s)", ErrAmbiguousRootRequestID, strings.Join(roots, ", "))
	}

	// Walk newest-to-oldest, pick first viable.
	for _, reqID := range ordered {
		entry := c[reqID]
		extra, _ := jsonExtras(reqID, entry, json)
		if hasQuorum(entry, extra.ECDSA, extra.EdDSA) {
			if reqID != ordered[0] {
				warnings = append(warnings, Warning{
					Code:    WarningReshareFallback,
					Message: fmt.Sprintf("chain head not viable, fell back to older reshare %s", reqID),
				})
			}
			if manifestHint != "" && manifestHint != reqID {
				warnings = append(warnings, Warning{
					Code: WarningReshareManifestDisagrees,
					Message: fmt.Sprintf("the bundle manifest names request %s as current, but the .dr files' previousRequestId links "+
						"give %s as the newest reshare with enough shares; using %s (the manifest is not signed, so it does not decide)",
						manifestHint, reqID, reqID),
				})
			}
			return reqID, warnings, nil
		}
	}

	// No viable reshare found.
	if len(ordered) > 0 {
		head := c[ordered[0]]
		extra, duplicates := jsonExtras(ordered[0], head, json)
		ecdsaCount := len(head.ecdsa) + extra.ECDSA
		eddsaCount := len(head.eddsa) + extra.EdDSA
		if head.hasEdDSA {
			return "", warnings, &notEnoughSharesError{duplicates: duplicates, err: fmt.Errorf(
				"not enough shares at any reshare (best candidate %s: %d/%d distinct ECDSA, %d/%d distinct EdDSA, need %d)",
				ordered[0], ecdsaCount, head.threshold, eddsaCount, head.threshold, head.threshold)}
		}
		return "", warnings, &notEnoughSharesError{duplicates: duplicates, err: fmt.Errorf(
			"not enough shares at any reshare (best candidate %s: %d distinct ECDSA, need %d)",
			ordered[0], ecdsaCount, head.threshold)}
	}
	return "", warnings, fmt.Errorf("no reshares found in chain")
}

// pickForListing returns a best-effort reshare for the vault listing pass.
// Always returns a request id (never empty for a non-empty chain), never errors.
func (c drReshareChain) pickForListing() string {
	if len(c) == 0 {
		return ""
	}
	return chainHeadID(c)
}

// chainHead returns request IDs ordered newest-first by finding unpointed-to roots
// and walking previousRequestId. Multiple roots means an ambiguous chain.
func chainHead(c drReshareChain) (ordered []string, roots []string) {
	referenced := make(map[string]bool, len(c))
	for _, entry := range c {
		if entry.previousRequestId != "" {
			referenced[entry.previousRequestId] = true
		}
	}
	for reqID := range c {
		if !referenced[reqID] {
			roots = append(roots, reqID)
		}
	}

	if len(roots) == 0 {
		// Cycle: every node is referenced. Treat all as disconnected roots.
		for reqID := range c {
			roots = append(roots, reqID)
		}
		sort.Strings(roots)
		return roots, roots
	}

	sort.Strings(roots)

	// Roots are newest (nothing points to them). Walk each one down via previousRequestId.
	visited := make(map[string]bool, len(c))
	for i := len(roots) - 1; i >= 0; i-- {
		cur := roots[i]
		for cur != "" && !visited[cur] {
			entry, ok := c[cur]
			if !ok {
				break
			}
			visited[cur] = true
			ordered = append(ordered, cur)
			cur = entry.previousRequestId
		}
	}
	return ordered, roots
}

// chainHeadID is a shortcut that returns a single head request id (lex-max root).
func chainHeadID(c drReshareChain) string {
	_, roots := chainHead(c)
	if len(roots) == 0 {
		return ""
	}
	sort.Strings(roots)
	return roots[len(roots)-1]
}

// hasQuorum reports whether a reshare has enough shares for reconstruction.
// extraECDSA/extraEdDSA are shares from other paths (e.g. JSON/mobile) that will
// combine with this reshare's .dr shares at reconstruction time.
func hasQuorum(entry *drVaultShares, extraECDSA, extraEdDSA int) bool {
	if entry.threshold < 1 {
		return false
	}
	if len(entry.ecdsa)+extraECDSA < entry.threshold {
		return false
	}
	if entry.hasEdDSA && len(entry.eddsa)+extraEdDSA < entry.threshold {
		return false
	}
	return true
}

// jsonExtras returns the extra share counts to add when evaluating a specific reshare.
// JSON-path shares count when they belong to the same reshare, OR when they have no
// request ID (legacy shares are not bound to a specific reshare). A signer already in the
// reshare's .dr shares is one share, not two, so it is not counted again; duplicates reports
// how many signers were left out that way.
func jsonExtras(reqID string, entry *drVaultShares, json jsonContribution) (jsonContribution, int) {
	if json.RequestID != "" && json.RequestID != reqID {
		return jsonContribution{}, 0
	}
	sharedECDSA := countShared(json.ECDSAShareIDs, entry.ecdsa, ecdsaSecrets, ecdsaOrder())
	sharedEdDSA := countShared(json.EdDSAShareIDs, entry.eddsa, eddsaSecrets, eddsaOrder())
	json.ECDSA -= sharedECDSA
	json.EdDSA -= sharedEdDSA
	return json, max(sharedECDSA, sharedEdDSA)
}

// notEnoughSharesError is a failed selection, carrying the signers the best candidate counted
// once because they came through both the JSON path and its .dr files.
type notEnoughSharesError struct {
	err        error
	duplicates int
}

func (e *notEnoughSharesError) Error() string { return e.err.Error() }
func (e *notEnoughSharesError) Unwrap() error { return e.err }

// rejectOnRequestIDDisagreement hard-errors if vID's chosen request id disagrees with one already
// recorded for it, since mixing shares from two reshares would silently produce a wrong key.
func rejectOnRequestIDDisagreement(vID, requestID string, clearVaults ClearVaultMap, vaultLastRequestIDs map[string]string) error {
	if glbRequestID, ok := vaultLastRequestIDs[vID]; ok && glbRequestID != requestID {
		vaultName := vID
		if cv, ok2 := clearVaults[vID]; ok2 && cv != nil {
			vaultName = cv.Name
		}
		return fmt.Errorf("⚠ vault `%s`: %w (%s vs %s)", vaultName, ErrRequestIDMismatch, glbRequestID, requestID)
	}
	vaultLastRequestIDs[vID] = requestID
	return nil
}
