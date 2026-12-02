// Copyright (C) 2021 io finnet group, inc.
// SPDX-License-Identifier: AGPL-3.0-or-later
// Full license text available in LICENSE file in repository root.

package pqrecovery

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os/exec"
)

const maxAuthorityResponse = 64 * 1024

type cappedResponse struct {
	bytes.Buffer
}

func (w *cappedResponse) Write(data []byte) (int, error) {
	if w.Len()+len(data) > maxAuthorityResponse {
		return 0, fmt.Errorf("response exceeds %d bytes", maxAuthorityResponse)
	}
	return w.Buffer.Write(data)
}

type authorityCommandRunner func(context.Context, string, string, []byte, io.Writer) error

func executeAuthorityCommand(ctx context.Context, path, operation string, body []byte, stdout io.Writer) error {
	cmd := exec.CommandContext(ctx, path, operation)
	cmd.Stdin = bytes.NewReader(body)
	cmd.Stdout = stdout
	cmd.Stderr = io.Discard
	return cmd.Run()
}

// CommandAuthority adapts an operator-supplied authority client executable.
// It never invokes a shell. The executable receives one argument (acquire,
// commit, or release), reads one JSON request from stdin and writes one JSON
// response to stdout. The service behind it carries the noncopyable state; the
// executable and this adapter do not make a local file into an authority.
type CommandAuthority struct {
	Path string

	// runner and bufferCleared are package-private test seams. Production always
	// uses executeAuthorityCommand and does not retain request/response storage.
	runner        authorityCommandRunner
	bufferCleared func(string, []byte)
}

type commitRequest struct {
	Lease    Lease       `json:"lease"`
	Expected AnchorState `json:"expected"`
	Next     AnchorState `json:"next"`
}

type releaseRequest struct {
	Lease Lease `json:"lease"`
}

type commandOK struct {
	OK bool `json:"ok"`
}

func (c CommandAuthority) clearBuffer(kind string, data []byte) {
	clear(data)
	if c.bufferCleared != nil {
		c.bufferCleared(kind, data)
	}
}

func (c CommandAuthority) strictResponse(data []byte, response any) error {
	var fields map[string]json.RawMessage
	defer func() {
		for _, raw := range fields {
			c.clearBuffer("response-field", raw)
		}
	}()
	if err := json.Unmarshal(data, &fields); err != nil {
		return err
	}
	var allowed map[string]bool
	switch response.(type) {
	case *Lease:
		allowed = map[string]bool{"token": true, "state": true}
	case *commandOK:
		allowed = map[string]bool{"ok": true}
	default:
		return fmt.Errorf("unsupported authority response type")
	}
	for field := range fields {
		if !allowed[field] {
			// Do not include the provider-controlled field name; it could itself
			// contain a capability or terminal control bytes.
			return fmt.Errorf("response contains an unknown field")
		}
	}
	return json.Unmarshal(data, response)
}

func (c CommandAuthority) invoke(ctx context.Context, operation string, request, response any) error {
	if c.Path == "" {
		return ErrAuthorityRequired
	}
	body, err := json.Marshal(request)
	if err != nil {
		return fmt.Errorf("encode authority %s request: %w", operation, err)
	}
	defer c.clearBuffer("request", body)

	var stdout cappedResponse
	defer func() { c.clearBuffer("response", stdout.Bytes()) }()
	runner := c.runner
	if runner == nil {
		runner = executeAuthorityCommand
	}
	if err := runner(ctx, c.Path, operation, body, &stdout); err != nil {
		// Do not copy provider output into this error: it may contain a lease
		// token or terminal control bytes. Provider logs carry its diagnosis.
		return fmt.Errorf("authority %s failed: %w", operation, err)
	}
	out := stdout.Bytes()
	if err := c.strictResponse(out, response); err != nil {
		return fmt.Errorf("decode authority %s response: %w", operation, err)
	}
	return nil
}

func (c CommandAuthority) Acquire(ctx context.Context, request AcquireRequest) (Lease, error) {
	defer clear(request.FirstUseEvidence)
	defer clear(request.HandoverEvidence)
	var lease Lease
	if err := c.invoke(ctx, "acquire", request, &lease); err != nil {
		clearLease(&lease)
		return Lease{}, err
	}
	if len(lease.Token) == 0 {
		clearLease(&lease)
		return Lease{}, fmt.Errorf("authority acquire returned an empty lease token")
	}
	return lease, nil
}

func (c CommandAuthority) Commit(ctx context.Context, lease Lease, expected, next AnchorState) error {
	var result commandOK
	if err := c.invoke(ctx, "commit", commitRequest{Lease: lease, Expected: expected, Next: next}, &result); err != nil {
		return err
	}
	if !result.OK {
		return fmt.Errorf("authority commit was not acknowledged")
	}
	return nil
}

func (c CommandAuthority) Release(ctx context.Context, lease Lease) error {
	defer clear(lease.Token)
	var result commandOK
	if err := c.invoke(ctx, "release", releaseRequest{Lease: lease}, &result); err != nil {
		return err
	}
	if !result.OK {
		return fmt.Errorf("authority release was not acknowledged")
	}
	return nil
}
