// Copyright (C) 2021 io finnet group, inc.
// SPDX-License-Identifier: AGPL-3.0-or-later
// Full license text available in LICENSE file in repository root.

package pqqualification

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestHTTPRPCResponseLimit(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		writer.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(writer, `{"jsonrpc":"2.0","id":1,"result":"%s"}`, strings.Repeat("x", 2048))
	}))
	defer server.Close()
	client, err := NewHTTPRPC(HTTPRPCOptions{Endpoint: server.URL, AllowHTTP: true, Timeout: time.Second, MaxResponse: 1024})
	require.NoError(t, err)
	var result string
	err = client.Call(context.Background(), "bounded", []any{}, &result)
	require.ErrorContains(t, err, "response exceeds 1024 bytes")
}

func TestHTTPRPCRespectsContextTimeoutAndDoesNotRetry(t *testing.T) {
	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		calls.Add(1)
		time.Sleep(100 * time.Millisecond)
		fmt.Fprint(writer, `{"jsonrpc":"2.0","id":1,"result":true}`)
	}))
	defer server.Close()
	client, err := NewHTTPRPC(HTTPRPCOptions{Endpoint: server.URL, AllowHTTP: true, Timeout: time.Second})
	require.NoError(t, err)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	var result bool
	err = client.Call(ctx, "slow", []any{}, &result)
	require.Error(t, err)
	require.ErrorIs(t, err, context.DeadlineExceeded)
	require.Equal(t, int32(1), calls.Load())
}

func TestHTTPRPCEndpointSecurity(t *testing.T) {
	_, err := NewHTTPRPC(HTTPRPCOptions{Endpoint: "http://node.invalid"})
	require.ErrorContains(t, err, "explicit allow-http")
	_, err = NewHTTPRPC(HTTPRPCOptions{Endpoint: "https://user:secret@node.invalid"})
	require.ErrorContains(t, err, "must not contain credentials")
	_, err = NewHTTPRPC(HTTPRPCOptions{Endpoint: "https://node.invalid/?token=secret"})
	require.ErrorContains(t, err, "query parameters")
}

func TestHTTPRPCRefusesRedirect(t *testing.T) {
	targetCalls := 0
	target := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		targetCalls++
	}))
	defer target.Close()
	redirect := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		http.Redirect(writer, request, target.URL, http.StatusTemporaryRedirect)
	}))
	defer redirect.Close()
	client, err := NewHTTPRPC(HTTPRPCOptions{Endpoint: redirect.URL, AllowHTTP: true, Timeout: time.Second})
	require.NoError(t, err)
	var result bool
	err = client.Call(context.Background(), "redirect", []any{}, &result)
	require.ErrorContains(t, err, "HTTP status 307")
	require.Zero(t, targetCalls)
}
