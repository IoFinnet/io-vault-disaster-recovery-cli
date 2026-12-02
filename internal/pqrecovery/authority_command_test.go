// Copyright (C) 2021 io finnet group, inc.
// SPDX-License-Identifier: AGPL-3.0-or-later
// Full license text available in LICENSE file in repository root.

package pqrecovery

import (
	"bytes"
	"context"
	"errors"
	"io"
	"testing"

	"github.com/stretchr/testify/require"
)

func allBytesZero(data []byte) bool {
	for _, value := range data {
		if value != 0 {
			return false
		}
	}
	return true
}

func TestCommandAuthorityClearsAcquireRequestAndResponseBuffers(t *testing.T) {
	firstUse := []byte("first-use-secret")
	handover := []byte("handover-secret")
	var serializedRequest []byte
	cleared := make(map[string]bool)
	authority := CommandAuthority{
		Path: "test-authority",
		runner: func(_ context.Context, _, operation string, body []byte, stdout io.Writer) error {
			require.Equal(t, "acquire", operation)
			require.Contains(t, string(body), "Zmlyc3QtdXNlLXNlY3JldA==")
			serializedRequest = body
			_, err := io.WriteString(stdout, `{"token":"bGVhc2UtY2FwYWJpbGl0eQ==","state":{}}`)
			return err
		},
		bufferCleared: func(kind string, data []byte) {
			cleared[kind] = allBytesZero(data)
		},
	}

	lease, err := authority.Acquire(context.Background(), AcquireRequest{
		FirstUseEvidence: firstUse,
		HandoverEvidence: handover,
	})
	require.NoError(t, err)
	require.Equal(t, []byte("lease-capability"), lease.Token)
	require.True(t, allBytesZero(serializedRequest))
	require.True(t, cleared["request"])
	require.True(t, cleared["response"])
	require.True(t, cleared["response-field"])
	require.True(t, allBytesZero(firstUse))
	require.True(t, allBytesZero(handover))
	clearLease(&lease)
}

func TestCommandAuthorityClearsBuffersAndLeaseAfterFailedRelease(t *testing.T) {
	token := []byte("live-lease-capability")
	var serializedRequest []byte
	cleared := make(map[string]bool)
	authority := CommandAuthority{
		Path: "test-authority",
		runner: func(_ context.Context, _, operation string, body []byte, stdout io.Writer) error {
			require.Equal(t, "release", operation)
			require.True(t, bytes.Contains(body, []byte("bGl2ZS1sZWFzZS1jYXBhYmlsaXR5")))
			serializedRequest = body
			_, _ = io.WriteString(stdout, `{"ok":false,"diagnostic":"sensitive-response"}`)
			return errors.New("injected release failure")
		},
		bufferCleared: func(kind string, data []byte) {
			cleared[kind] = allBytesZero(data)
		},
	}

	err := authority.Release(context.Background(), Lease{Token: token})
	require.ErrorContains(t, err, "authority release failed")
	require.True(t, allBytesZero(serializedRequest))
	require.True(t, cleared["request"])
	require.True(t, cleared["response"])
	require.True(t, allBytesZero(token))
}

func TestCommandAuthorityClearsPartiallyDecodedLeaseOnError(t *testing.T) {
	var decodedToken []byte
	authority := CommandAuthority{
		Path: "test-authority",
		runner: func(_ context.Context, _, _ string, _ []byte, stdout io.Writer) error {
			_, err := io.WriteString(stdout, `{"token":"cGFydGlhbC1sZWFzZQ==","state":{}} trailing`)
			return err
		},
		bufferCleared: func(kind string, data []byte) {
			if kind == "response" {
				decodedToken = data
			}
		},
	}

	lease, err := authority.Acquire(context.Background(), AcquireRequest{})
	require.ErrorContains(t, err, "decode authority acquire response")
	require.Empty(t, lease.Token)
	// The serialized response, including the token text, is wiped even when a
	// valid first object was decoded before trailing data was rejected.
	require.True(t, allBytesZero(decodedToken))
}
