// Copyright (C) 2021 io finnet group, inc.
// SPDX-License-Identifier: AGPL-3.0-or-later
// Full license text available in LICENSE file in repository root.

package pqqualification

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync/atomic"
	"time"
	"unicode"
)

const (
	DefaultRPCTimeout   = 15 * time.Second
	DefaultMaxRPCBody   = int64(4 << 20)
	MaxRPCRequestBody   = 256 << 10
	maxRPCErrorTextSize = 512
)

// RPC is the deliberately small JSON-RPC seam used by the qualification run.
type RPC interface {
	Call(context.Context, string, any, any) error
}

// HTTPRPCOptions configures a bounded, no-redirect JSON-RPC transport.
type HTTPRPCOptions struct {
	Endpoint      string
	Authorization string
	AllowHTTP     bool
	Timeout       time.Duration
	MaxResponse   int64
}

// HTTPRPC is a strict JSON-RPC 2.0 client. It performs no retries.
type HTTPRPC struct {
	endpoint      string
	authorization string
	timeout       time.Duration
	maxResponse   int64
	client        *http.Client
	nextID        atomic.Uint64
}

// NewHTTPRPC validates the endpoint and creates a transport that ignores proxy
// environment variables, refuses redirects and caps every response.
func NewHTTPRPC(opts HTTPRPCOptions) (*HTTPRPC, error) {
	u, err := url.Parse(opts.Endpoint)
	if err != nil || u.Host == "" || (u.Scheme != "https" && u.Scheme != "http") {
		return nil, fmt.Errorf("RPC endpoint must be an absolute http(s) URL")
	}
	if u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return nil, fmt.Errorf("RPC endpoint must not contain credentials, query parameters, or a fragment")
	}
	if u.Scheme == "http" && !opts.AllowHTTP {
		return nil, fmt.Errorf("plain HTTP RPC requires explicit allow-http approval")
	}
	if opts.Timeout == 0 {
		opts.Timeout = DefaultRPCTimeout
	}
	if opts.Timeout < time.Second || opts.Timeout > time.Minute {
		return nil, fmt.Errorf("RPC timeout must be between 1s and 1m")
	}
	if opts.MaxResponse == 0 {
		opts.MaxResponse = DefaultMaxRPCBody
	}
	if opts.MaxResponse < 1024 || opts.MaxResponse > 16<<20 {
		return nil, fmt.Errorf("RPC response limit must be between 1 KiB and 16 MiB")
	}
	transport := &http.Transport{
		Proxy:                 nil,
		DialContext:           (&net.Dialer{Timeout: opts.Timeout, KeepAlive: 30 * time.Second}).DialContext,
		TLSClientConfig:       &tls.Config{MinVersion: tls.VersionTLS12},
		TLSHandshakeTimeout:   opts.Timeout,
		ResponseHeaderTimeout: opts.Timeout,
		ExpectContinueTimeout: time.Second,
		MaxIdleConns:          2,
		MaxIdleConnsPerHost:   2,
		IdleConnTimeout:       30 * time.Second,
		DisableCompression:    true,
	}
	client := &http.Client{
		Transport: transport,
		Timeout:   opts.Timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	return &HTTPRPC{
		endpoint: u.String(), authorization: opts.Authorization,
		timeout: opts.Timeout, maxResponse: opts.MaxResponse, client: client,
	}, nil
}

type rpcRequest struct {
	JSONRPC string `json:"jsonrpc"`
	ID      uint64 `json:"id"`
	Method  string `json:"method"`
	Params  any    `json:"params"`
}

type rpcError struct {
	Code    int             `json:"code"`
	Message string          `json:"message"`
	Data    json.RawMessage `json:"data,omitempty"`
}

type rpcResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      uint64          `json:"id"`
	Result  json.RawMessage `json:"result,omitempty"`
	Error   *rpcError       `json:"error,omitempty"`
}

func safeRPCText(value string) string {
	var out strings.Builder
	for _, r := range value {
		if out.Len() >= maxRPCErrorTextSize {
			break
		}
		if unicode.IsPrint(r) && r != '\n' && r != '\r' {
			out.WriteRune(r)
		} else {
			out.WriteRune('?')
		}
	}
	return out.String()
}

// Call performs one bounded request and strictly checks the response envelope.
func (c *HTTPRPC) Call(ctx context.Context, method string, params any, result any) error {
	if c == nil || c.client == nil {
		return fmt.Errorf("missing RPC client")
	}
	if ctx == nil {
		return fmt.Errorf("nil RPC context")
	}
	id := c.nextID.Add(1)
	body, err := json.Marshal(rpcRequest{JSONRPC: "2.0", ID: id, Method: method, Params: params})
	if err != nil {
		return fmt.Errorf("encode RPC %s request: %w", method, err)
	}
	if len(body) > MaxRPCRequestBody {
		return fmt.Errorf("RPC %s request exceeds %d bytes", method, MaxRPCRequestBody)
	}
	callCtx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(callCtx, http.MethodPost, c.endpoint, bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("create RPC %s request: %w", method, err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Accept-Encoding", "identity")
	if c.authorization != "" {
		req.Header.Set("Authorization", c.authorization)
	}
	resp, err := c.client.Do(req)
	if err != nil {
		return fmt.Errorf("RPC %s transport failed: %w", method, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return fmt.Errorf("RPC %s returned HTTP status %d", method, resp.StatusCode)
	}
	responseBody, err := io.ReadAll(io.LimitReader(resp.Body, c.maxResponse+1))
	if err != nil {
		return fmt.Errorf("read RPC %s response: %w", method, err)
	}
	if int64(len(responseBody)) > c.maxResponse {
		return fmt.Errorf("RPC %s response exceeds %d bytes", method, c.maxResponse)
	}
	var envelope rpcResponse
	if err := strictJSON(responseBody, &envelope); err != nil {
		return fmt.Errorf("decode RPC %s response: %w", method, err)
	}
	if envelope.JSONRPC != "2.0" || envelope.ID != id {
		return fmt.Errorf("RPC %s response has mismatched protocol or id", method)
	}
	if envelope.Error != nil && len(envelope.Result) != 0 {
		return fmt.Errorf("RPC %s response contains both result and error", method)
	}
	if envelope.Error != nil {
		return fmt.Errorf("RPC %s error %d: %s", method, envelope.Error.Code, safeRPCText(envelope.Error.Message))
	}
	if len(envelope.Result) == 0 {
		return fmt.Errorf("RPC %s response is missing result", method)
	}
	if result == nil {
		return nil
	}
	if err := json.Unmarshal(envelope.Result, result); err != nil {
		return fmt.Errorf("decode RPC %s result: %w", method, err)
	}
	return nil
}
