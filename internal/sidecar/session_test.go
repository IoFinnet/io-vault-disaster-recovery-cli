// Copyright (C) 2021 io finnet group, inc.
// SPDX-License-Identifier: AGPL-3.0-or-later
// Full license text available in LICENSE file in repository root.

package sidecar_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/IoFinnet/io-vault-disaster-recovery-cli/internal/sidecar"
	"github.com/IoFinnet/io-vault-disaster-recovery-cli/internal/sidecar/protocol"
	"github.com/IoFinnet/io-vault-disaster-recovery-cli/internal/sidecar/sidecartest"
)

type response struct {
	V      int             `json:"v"`
	ID     uint32          `json:"id"`
	OK     bool            `json:"ok"`
	Result json.RawMessage `json:"result"`
	Error  *struct {
		Code    string `json:"code"`
		Message string `json:"message"`
	} `json:"error"`
	Warnings []protocol.Warning `json:"warnings"`
}

// harness runs a session on pipes and talks to it as the main process would.
type harness struct {
	t       *testing.T
	backend *sidecartest.Backend
	in      *io.PipeWriter
	out     *io.PipeReader
	code    chan int
	nextID  uint32
	// frames go to the session through a writer goroutine, in order, so the test can send a
	// request without reading the last answer first, as the relay's asynchronous writes do.
	frames chan []byte
}

func start(t *testing.T, tweak func(*sidecar.Config)) *harness {
	t.Helper()
	b := sidecartest.New()
	return startWith(t, b, b, tweak)
}

// startWith runs a session on backend; inner is the stand-in whose counters the test reads.
func startWith(t *testing.T, backend sidecar.Backend, inner *sidecartest.Backend, tweak func(*sidecar.Config)) *harness {
	t.Helper()
	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	h := &harness{t: t, backend: inner, in: inW, out: outR, code: make(chan int, 1), nextID: 1, frames: make(chan []byte, 1024)}
	go func() {
		for f := range h.frames {
			if f == nil {
				inW.Close()
				continue
			}
			inW.Write(f) // fails once the session has stopped reading; the test sees it in the answers
		}
	}()
	cfg := sidecar.Config{In: inR, Out: outW, Backend: backend, Tool: "test"}
	if tweak != nil {
		tweak(&cfg)
	}
	go func() {
		code := sidecar.Run(cfg)
		outW.Close()
		h.code <- code
	}()
	t.Cleanup(func() {
		h.closeInput()
		close(h.frames)
		go io.Copy(io.Discard, outR)
		select {
		case <-h.code:
		case <-time.After(10 * time.Second):
			t.Error("session did not end")
		}
	})
	return h
}

func (h *harness) sendRaw(body []byte) {
	h.write(append(binary.BigEndian.AppendUint32(nil, uint32(len(body))), body...))
}

// write queues raw bytes for the session's stdin.
func (h *harness) write(b []byte) {
	select {
	case h.frames <- b:
	default:
		h.t.Fatal("write queue full")
	}
}

// closeInput closes the session's stdin once everything queued before it has been written.
func (h *harness) closeInput() {
	defer func() { recover() }() // the queue is closed after cleanup
	h.frames <- nil
}

// send sends a request with the next id and returns that id.
func (h *harness) send(op string, args any) uint32 {
	h.t.Helper()
	id := h.nextID
	h.nextID++
	a, err := json.Marshal(args)
	if err != nil {
		h.t.Fatal(err)
	}
	h.sendRaw([]byte(fmt.Sprintf(`{"v":1,"id":%d,"op":%q,"args":%s}`, id, op, a)))
	return id
}

func (h *harness) read() response {
	h.t.Helper()
	type res struct {
		r   response
		err error
	}
	ch := make(chan res, 1)
	go func() {
		var hdr [4]byte
		if _, err := io.ReadFull(h.out, hdr[:]); err != nil {
			ch <- res{err: err}
			return
		}
		body := make([]byte, binary.BigEndian.Uint32(hdr[:]))
		if _, err := io.ReadFull(h.out, body); err != nil {
			ch <- res{err: err}
			return
		}
		var r response
		err := json.Unmarshal(body, &r)
		ch <- res{r: r, err: err}
	}()
	select {
	case got := <-ch:
		if got.err != nil {
			h.t.Fatalf("read: %v", got.err)
		}
		return got.r
	case <-time.After(10 * time.Second):
		h.t.Fatal("no response")
	}
	return response{}
}

// call sends a request and returns its response, which must carry the request's id.
func (h *harness) call(op string, args any) response {
	h.t.Helper()
	id := h.send(op, args)
	r := h.read()
	if r.ID != id || r.V != 1 {
		h.t.Fatalf("%s: response id %d v %d, want id %d", op, r.ID, r.V, id)
	}
	return r
}

func (h *harness) ok(op string, args any, result any) response {
	h.t.Helper()
	r := h.call(op, args)
	if !r.OK {
		h.t.Fatalf("%s failed: %+v", op, r.Error)
	}
	if result != nil {
		if err := json.Unmarshal(r.Result, result); err != nil {
			h.t.Fatalf("%s result: %v", op, err)
		}
	}
	return r
}

func (h *harness) opError(op string, args any, code string) {
	h.t.Helper()
	r := h.call(op, args)
	if r.OK || r.Error == nil || r.Error.Code != code {
		h.t.Fatalf("%s: got %+v %s, want error %s", op, r.Error, r.Result, code)
	}
}

// fatal expects a protocol error response with code, then the session to exit with code 2.
func (h *harness) fatal(code string) response {
	h.t.Helper()
	r := h.read()
	if r.OK || r.Error == nil || r.Error.Code != code {
		h.t.Fatalf("got %+v, want protocol error %s", r.Error, code)
	}
	h.wantExit(sidecar.ExitProtocol)
	return r
}

func (h *harness) wantExit(want int) {
	h.t.Helper()
	select {
	case got := <-h.code:
		if got != want {
			h.t.Fatalf("exit code %d, want %d", got, want)
		}
		h.code <- got
	case <-time.After(10 * time.Second):
		h.t.Fatalf("session did not exit (want %d)", want)
	}
}

func (h *harness) hello() {
	h.t.Helper()
	var res protocol.HelloResult
	h.ok(protocol.OpHello, map[string]any{"versions": []int{1}}, &res)
	if res.Version != 1 || res.MaxRequestBytes != protocol.MaxRequestBytes || res.Tool != "test" {
		h.t.Fatalf("hello result %+v", res)
	}
}

func abs(name string) string {
	if runtime.GOOS == "windows" {
		return `C:\backups\` + name
	}
	return "/backups/" + name
}

func b64(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }

// recovered runs a session up to a successful recover.
func recovered(t *testing.T, tweak func(*sidecar.Config)) (*harness, protocol.RecoverResult) {
	t.Helper()
	h := start(t, tweak)
	h.hello()
	var added protocol.AddInputsResult
	h.ok(protocol.OpAddInputs, map[string]any{"paths": []string{abs("signer.json")}}, &added)
	h.ok(protocol.OpSetMnemonic, map[string]any{"input": added.Inputs[0].ID, "mnemonic": b64("legal winner thank year")}, nil)
	var rec protocol.RecoverResult
	h.ok(protocol.OpRecover, map[string]any{"vault": sidecartest.VaultID}, &rec)
	return h, rec
}

func TestFullFlow(t *testing.T) {
	h := start(t, nil)
	h.hello()

	var added protocol.AddInputsResult
	h.ok(protocol.OpAddInputs, map[string]any{"paths": []string{abs("backup.zip"), abs("vs.dr")}}, &added)
	if len(added.Inputs) != 3 || added.Inputs[0].Source != "backup.zip" || added.Inputs[2].Kind != protocol.KindDR {
		t.Fatalf("inputs %+v", added.Inputs)
	}
	for _, in := range added.Inputs {
		if !protocol.IsID(in.ID) {
			t.Fatalf("input id %q", in.ID)
		}
	}
	h.opError(protocol.OpVerify, map[string]any{}, protocol.CodeKeyRequired)
	h.ok(protocol.OpAddKeyFile, map[string]any{"path": abs("vs.pem")}, nil)
	h.opError(protocol.OpVerify, map[string]any{}, protocol.CodeMnemonicRequired)
	h.opError(protocol.OpSetMnemonic, map[string]any{"input": added.Inputs[2].ID, "mnemonic": b64("a b")}, protocol.CodeMnemonicNotNeeded)
	h.opError(protocol.OpSetMnemonic, map[string]any{"input": added.Inputs[0].ID, "mnemonic": b64("one")}, protocol.CodeInvalidMnemonic)
	h.ok(protocol.OpSetMnemonic, map[string]any{"input": added.Inputs[0].ID, "mnemonic": b64("legal winner")}, nil)
	h.ok(protocol.OpSetMnemonic, map[string]any{"input": added.Inputs[1].ID, "mnemonic": b64("wrong phrase")}, nil)
	h.opError(protocol.OpVerify, map[string]any{}, protocol.CodeWrongMnemonic)
	h.ok(protocol.OpSetMnemonic, map[string]any{"input": added.Inputs[1].ID, "mnemonic": b64("letter advice")}, nil)

	var ver protocol.VerifyResult
	r := h.ok(protocol.OpVerify, map[string]any{}, &ver)
	if len(ver.Vaults) != 1 || ver.Vaults[0].ID != sidecartest.VaultID || len(r.Warnings) != 1 {
		t.Fatalf("verify %+v warnings %+v", ver, r.Warnings)
	}

	h.opError(protocol.OpRecover, map[string]any{"vault": "nope"}, protocol.CodeUnknownVault)
	var rec protocol.RecoverResult
	r = h.ok(protocol.OpRecover, map[string]any{"vault": sidecartest.VaultID, "threshold": 2}, &rec)
	if rec.ECDSA.EthereumAddress != sidecartest.EthAddress || rec.EdDSA == nil || rec.ExpiresInSeconds != 300 {
		t.Fatalf("recover %+v", rec)
	}
	if !protocol.IsID(rec.ECDSA.Handle) || !protocol.IsID(rec.EdDSA.Handle) || rec.ECDSA.Handle == rec.EdDSA.Handle {
		t.Fatalf("handles %q %q", rec.ECDSA.Handle, rec.EdDSA.Handle)
	}
	// SR-19: no private key in the recover response.
	if bytes.Contains(r.Result, []byte(sidecartest.ECDSASecretHex)) || bytes.Contains(r.Result, []byte(sidecartest.EdDSASecretHex)) {
		t.Fatal("recover result holds a private key")
	}

	var sec struct{ Secret string }
	h.ok(protocol.OpReveal, map[string]any{"handle": rec.ECDSA.Handle, "format": "hex"}, &sec)
	if sec.Secret != sidecartest.ECDSASecretHex {
		t.Fatalf("reveal %q", sec.Secret)
	}
	h.ok(protocol.OpReveal, map[string]any{"handle": rec.ECDSA.Handle, "format": "wif_mainnet"}, &sec)
	if sec.Secret != sidecartest.WIFMainnet {
		t.Fatalf("reveal wif %q", sec.Secret)
	}
	h.ok(protocol.OpReveal, map[string]any{"handle": rec.EdDSA.Handle, "format": "hex"}, &sec)
	if sec.Secret != sidecartest.EdDSASecretHex {
		t.Fatalf("reveal eddsa %q", sec.Secret)
	}
	h.opError(protocol.OpReveal, map[string]any{"handle": rec.EdDSA.Handle, "format": "wif_mainnet"}, protocol.CodeInternal)

	dir := t.TempDir()
	out := filepath.Join(dir, "wallet.json")
	var exp protocol.ExportResult
	h.ok(protocol.OpExport, map[string]any{"handle": rec.ECDSA.Handle, "format": "keystore_v3", "path": out, "password": b64("pw")}, &exp)
	if exp.Path != out {
		t.Fatalf("export path %q", exp.Path)
	}
	if fi, err := os.Stat(out); err != nil || (runtime.GOOS != "windows" && fi.Mode().Perm() != 0o600) {
		t.Fatalf("export file: %v %v", fi, err)
	}
	h.opError(protocol.OpExport, map[string]any{"handle": rec.ECDSA.Handle, "format": "keystore_v3", "path": out, "password": b64("pw")}, protocol.CodeExportExists)

	// reset drops the keys and the inputs.
	h.ok(protocol.OpReset, map[string]any{}, nil)
	if h.backend.LiveKeys() != 0 || h.backend.Resets() != 1 {
		t.Fatalf("after reset: %d live keys, %d resets", h.backend.LiveKeys(), h.backend.Resets())
	}
	h.opError(protocol.OpReveal, map[string]any{"handle": rec.ECDSA.Handle, "format": "hex"}, protocol.CodeUnknownHandle)
	h.opError(protocol.OpVerify, map[string]any{}, protocol.CodeNoInputs)
}

func TestHandlesDroppedByInputChanges(t *testing.T) {
	for _, op := range []struct {
		name string
		args map[string]any
	}{
		{protocol.OpAddInputs, map[string]any{"paths": []string{abs("other.json")}}},
		{protocol.OpAddKeyFile, map[string]any{"path": abs("k.pem")}},
		{protocol.OpVerify, map[string]any{}},
		{protocol.OpRecover, map[string]any{"vault": sidecartest.VaultID}},
	} {
		t.Run(op.name, func(t *testing.T) {
			h, rec := recovered(t, nil)
			h.call(op.name, op.args)
			h.opError(protocol.OpReveal, map[string]any{"handle": rec.ECDSA.Handle, "format": "hex"}, protocol.CodeUnknownHandle)
		})
	}
}

func TestHandleExpiry(t *testing.T) {
	h, rec := recovered(t, func(c *sidecar.Config) { c.HandleTTL = 200 * time.Millisecond })
	if rec.ExpiresInSeconds != 0 {
		t.Fatalf("expiresInSeconds %d", rec.ExpiresInSeconds)
	}
	deadline := time.Now().Add(5 * time.Second)
	for h.backend.LiveKeys() != 0 {
		if time.Now().After(deadline) {
			t.Fatal("keys not destroyed after the handle expired")
		}
		time.Sleep(20 * time.Millisecond)
	}
	h.opError(protocol.OpReveal, map[string]any{"handle": rec.ECDSA.Handle, "format": "hex"}, protocol.CodeUnknownHandle)
}

func TestUnknownHandle(t *testing.T) {
	h := start(t, nil)
	h.hello()
	h.opError(protocol.OpReveal, map[string]any{"handle": strings.Repeat("ab", 16), "format": "hex"}, protocol.CodeUnknownHandle)
	h.opError(protocol.OpExport, map[string]any{"handle": strings.Repeat("ab", 16), "format": "keystore_v3", "path": abs("w.json"), "password": b64("p")}, protocol.CodeUnknownHandle)
}

func TestBadPaths(t *testing.T) {
	h := start(t, nil)
	h.hello()
	for _, p := range []string{"relative/a.json", `\\server\share\a.json`, "//server/share/a.json", `\\?\C:\a.json`,
		`\\.\pipe\x`, `\??\UNC\server\share\a.json`, `/\server\share`, `\/server/share`} {
		h.opError(protocol.OpAddInputs, map[string]any{"paths": []string{p}}, protocol.CodeBadPath)
		h.opError(protocol.OpAddKeyFile, map[string]any{"path": p}, protocol.CodeBadPath)
	}
	h.opError(protocol.OpAddInputs, map[string]any{"paths": []string{abs("bad.bin")}}, protocol.CodeUnsupportedInput)
	// The session goes on after operation errors.
	h.ok(protocol.OpAddInputs, map[string]any{"paths": []string{abs("a.json")}}, nil)
}

func TestCancel(t *testing.T) {
	h := start(t, nil)
	h.hello()
	h.ok(protocol.OpAddInputs, map[string]any{"paths": []string{abs("vs.dr")}}, nil)
	h.ok(protocol.OpAddKeyFile, map[string]any{"path": abs("k.pem")}, nil)

	slow := h.send(protocol.OpRecover, map[string]any{"vault": sidecartest.SlowVaultID})
	cancel := h.send(protocol.OpCancel, map[string]any{"request": slow})
	got := map[uint32]response{}
	for len(got) < 2 {
		r := h.read()
		got[r.ID] = r
	}
	if r := got[cancel]; !r.OK || string(r.Result) != `{"cancelled":true}` {
		t.Fatalf("cancel response %+v %s", r.Error, r.Result)
	}
	if r := got[slow]; r.OK || r.Error.Code != protocol.CodeCancelled {
		t.Fatalf("cancelled request answered %+v", r.Error)
	}
	// The session goes on.
	h.ok(protocol.OpVerify, map[string]any{}, nil)
}

func TestProtocolErrors(t *testing.T) {
	cases := []struct {
		name string
		run  func(h *harness)
		code string
	}{
		{"first request not hello", func(h *harness) { h.send(protocol.OpVerify, map[string]any{}) }, protocol.CodeOutOfOrder},
		{"second hello", func(h *harness) { h.hello(); h.send(protocol.OpHello, map[string]any{"versions": []int{1}}) }, protocol.CodeOutOfOrder},
		{"no common version", func(h *harness) { h.send(protocol.OpHello, map[string]any{"versions": []int{2, 3}}) }, protocol.CodeUnsupportedVersion},
		{"id not increasing", func(h *harness) {
			h.hello()
			h.nextID = 1
			h.send(protocol.OpVerify, map[string]any{})
		}, protocol.CodeBadEnvelope},
		{"cancel for a request never sent", func(h *harness) { h.hello(); h.send(protocol.OpCancel, map[string]any{"request": 5}) }, protocol.CodeOutOfOrder},
		{"cancel for itself", func(h *harness) { h.hello(); h.send(protocol.OpCancel, map[string]any{"request": 2}) }, protocol.CodeOutOfOrder},
		{"request while another runs", func(h *harness) {
			h.hello()
			h.ok(protocol.OpAddInputs, map[string]any{"paths": []string{abs("vs.dr")}}, nil)
			h.ok(protocol.OpAddKeyFile, map[string]any{"path": abs("k.pem")}, nil)
			h.send(protocol.OpRecover, map[string]any{"vault": sidecartest.SlowVaultID})
			h.send(protocol.OpVerify, map[string]any{})
		}, protocol.CodeOutOfOrder},
		{"cancel for a later request while one runs", func(h *harness) {
			h.hello()
			h.ok(protocol.OpAddInputs, map[string]any{"paths": []string{abs("vs.dr")}}, nil)
			h.ok(protocol.OpAddKeyFile, map[string]any{"path": abs("k.pem")}, nil)
			id := h.send(protocol.OpRecover, map[string]any{"vault": sidecartest.SlowVaultID})
			h.send(protocol.OpCancel, map[string]any{"request": id + 5})
		}, protocol.CodeOutOfOrder},
		{"unknown op", func(h *harness) { h.hello(); h.send("eval", map[string]any{}) }, protocol.CodeUnknownOp},
		{"bad json", func(h *harness) { h.hello(); h.sendRaw([]byte(`{"v":1,`)) }, protocol.CodeBadJSON},
		{"lone surrogate", func(h *harness) {
			h.hello()
			h.sendRaw([]byte(`{"v":1,"id":2,"op":"add_key_file","args":{"path":"/a\ud800.pem"}}`))
		}, protocol.CodeBadJSON},
		{"id skips one", func(h *harness) {
			h.hello()
			h.nextID = 3
			h.send(protocol.OpReset, map[string]any{})
		}, protocol.CodeBadEnvelope},
		{"oversized frame", func(h *harness) {
			h.hello()
			h.write(binary.BigEndian.AppendUint32(nil, protocol.MaxRequestBytes+1))
		}, protocol.CodeBadFrame},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			h := start(t, nil)
			c.run(h)
			// Skip the answers to the setup requests. A request still running when the protocol
			// error comes is not answered: the session ends.
			for {
				r := h.read()
				if r.OK {
					continue
				}
				if r.Error.Code != c.code {
					t.Fatalf("got %+v, want %s", r.Error, c.code)
				}
				break
			}
			h.wantExit(sidecar.ExitProtocol)
			if h.backend.Resets() != 1 {
				t.Fatalf("backend reset %d times on a protocol error", h.backend.Resets())
			}
		})
	}
}

func TestProtocolErrorClearsSecrets(t *testing.T) {
	h, _ := recovered(t, nil)
	mnemonics := h.backend.Mnemonics()
	h.send("eval", map[string]any{})
	h.fatal(protocol.CodeUnknownOp)
	if h.backend.LiveKeys() != 0 {
		t.Fatal("keys left after a protocol error")
	}
	for _, m := range mnemonics {
		if !bytes.Equal(m, make([]byte, len(m))) {
			t.Fatal("mnemonic left after a protocol error")
		}
	}
}

func TestBodyTimeout(t *testing.T) {
	h := start(t, func(c *sidecar.Config) { c.BodyTimeout = 100 * time.Millisecond })
	h.write(binary.BigEndian.AppendUint32(nil, 50))
	h.write([]byte(`{"v":1`))
	h.fatal(protocol.CodeBadFrame)
}

func TestEOFClearsAndExits(t *testing.T) {
	h, _ := recovered(t, nil)
	h.closeInput()
	h.wantExit(sidecar.ExitOK)
	if h.backend.LiveKeys() != 0 || h.backend.Resets() != 1 {
		t.Fatalf("after EOF: %d live keys, %d resets", h.backend.LiveKeys(), h.backend.Resets())
	}
}

func TestEOFCancelsRunningRequest(t *testing.T) {
	h := start(t, nil)
	h.hello()
	h.ok(protocol.OpAddInputs, map[string]any{"paths": []string{abs("vs.dr")}}, nil)
	h.ok(protocol.OpAddKeyFile, map[string]any{"path": abs("k.pem")}, nil)
	h.send(protocol.OpRecover, map[string]any{"vault": sidecartest.SlowVaultID})
	h.closeInput()
	h.wantExit(sidecar.ExitOK)
	if h.backend.Resets() != 1 {
		t.Fatal("backend not reset")
	}
}

func TestIdleTimeout(t *testing.T) {
	h, _ := recovered(t, func(c *sidecar.Config) { c.IdleTimeout = 200 * time.Millisecond })
	h.wantExit(sidecar.ExitOK)
	if h.backend.LiveKeys() != 0 || h.backend.Resets() != 1 {
		t.Fatal("idle exit left secrets")
	}
}

func TestCancelAfterFinishIsAnsweredFalse(t *testing.T) {
	h := start(t, nil)
	h.hello()
	for i := 0; i < 200; i++ {
		id := h.send(protocol.OpReset, map[string]any{})
		cancel := h.send(protocol.OpCancel, map[string]any{"request": id})
		got := map[uint32]response{}
		for len(got) < 2 {
			r := h.read()
			got[r.ID] = r
		}
		if r := got[id]; !r.OK {
			t.Fatalf("reset answered %+v", r.Error)
		}
		if r := got[cancel]; !r.OK || (string(r.Result) != `{"cancelled":false}` && string(r.Result) != `{"cancelled":true}`) {
			t.Fatalf("cancel answered %+v %s", r.Error, r.Result)
		}
	}
	// A cancel for an old request, with nothing running.
	var c protocol.CancelResult
	h.ok(protocol.OpCancel, map[string]any{"request": 1}, &c)
	if c.Cancelled {
		t.Fatal("cancel of a finished request reported true")
	}
}

func TestEOFInsideFrameExitsCleanly(t *testing.T) {
	h, _ := recovered(t, nil)
	h.write([]byte{0, 0})
	h.closeInput()
	h.wantExit(sidecar.ExitOK)
	if h.backend.LiveKeys() != 0 || h.backend.Resets() != 1 {
		t.Fatal("secrets left after EOF inside a frame")
	}
}

func TestIdleTimeoutWaitsForRunningRequest(t *testing.T) {
	h := start(t, func(c *sidecar.Config) { c.IdleTimeout = 100 * time.Millisecond })
	h.hello()
	h.ok(protocol.OpAddInputs, map[string]any{"paths": []string{abs("vs.dr")}}, nil)
	h.ok(protocol.OpAddKeyFile, map[string]any{"path": abs("k.pem")}, nil)
	slow := h.send(protocol.OpRecover, map[string]any{"vault": sidecartest.SlowVaultID})
	time.Sleep(400 * time.Millisecond)
	select {
	case code := <-h.code:
		t.Fatalf("session exited (%d) while a request was running", code)
	default:
	}
	h.send(protocol.OpCancel, map[string]any{"request": slow})
	for i := 0; i < 2; i++ {
		h.read()
	}
	h.wantExit(sidecar.ExitOK)
}

// finishAfterCancel adds inputs only after the request was cancelled, and reports success: the
// work is done, so the answer must be the result, not "cancelled".
type finishAfterCancel struct {
	*sidecartest.Backend
	started chan struct{}
}

func (b finishAfterCancel) AddInputs(ctx context.Context, paths []string) ([]protocol.Input, []protocol.Warning, error) {
	close(b.started)
	<-ctx.Done()
	return b.Backend.AddInputs(context.Background(), paths)
}

func TestFinishedWorkIsAnsweredWithItsResult(t *testing.T) {
	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	b := finishAfterCancel{Backend: sidecartest.New(), started: make(chan struct{})}
	h := &harness{t: t, backend: b.Backend, in: inW, out: outR, code: make(chan int, 1), nextID: 1, frames: make(chan []byte, 16)}
	go func() {
		for f := range h.frames {
			if f == nil {
				inW.Close()
				continue
			}
			inW.Write(f)
		}
	}()
	go func() {
		code := sidecar.Run(sidecar.Config{In: inR, Out: outW, Backend: b, Tool: "test"})
		outW.Close()
		h.code <- code
	}()
	defer func() { h.closeInput(); close(h.frames); go io.Copy(io.Discard, outR); <-h.code }()

	h.hello()
	id := h.send(protocol.OpAddInputs, map[string]any{"paths": []string{abs("a.json")}})
	<-b.started
	cancel := h.send(protocol.OpCancel, map[string]any{"request": id})
	got := map[uint32]response{}
	for len(got) < 2 {
		r := h.read()
		got[r.ID] = r
	}
	if r := got[id]; !r.OK {
		t.Fatalf("finished add_inputs answered %+v", r.Error)
	}
	if r := got[cancel]; !r.OK || string(r.Result) != `{"cancelled":true}` {
		t.Fatalf("cancel answered %+v %s", r.Error, r.Result)
	}
}

// slowRevealKey blocks in Reveal until released, to let the handles expire meanwhile.
type slowRevealKey struct {
	sidecar.Key
	release   chan struct{}
	revealing chan struct{}
}

func (k *slowRevealKey) Reveal(format string) ([]byte, error) {
	close(k.revealing)
	<-k.release
	return k.Key.Reveal(format)
}

type slowRevealBackend struct {
	*sidecartest.Backend
	key *slowRevealKey
}

func (b slowRevealBackend) Recover(ctx context.Context, a protocol.RecoverArgs) (*sidecar.Recovered, []protocol.Warning, error) {
	rec, w, err := b.Backend.Recover(ctx, a)
	if err == nil {
		b.key.Key = rec.ECDSA.Key
		rec.ECDSA.Key = b.key
	}
	return rec, w, err
}

func TestHandlesExpireOnlyAfterARunningReveal(t *testing.T) {
	key := &slowRevealKey{release: make(chan struct{}), revealing: make(chan struct{})}
	inner := sidecartest.New()
	b := slowRevealBackend{Backend: inner, key: key}
	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	h := &harness{t: t, backend: inner, in: inW, out: outR, code: make(chan int, 1), nextID: 1, frames: make(chan []byte, 16)}
	go func() {
		for f := range h.frames {
			if f == nil {
				inW.Close()
				continue
			}
			inW.Write(f)
		}
	}()
	go func() {
		code := sidecar.Run(sidecar.Config{In: inR, Out: outW, Backend: b, Tool: "test", HandleTTL: 100 * time.Millisecond})
		outW.Close()
		h.code <- code
	}()
	defer func() { h.closeInput(); close(h.frames); go io.Copy(io.Discard, outR); <-h.code }()

	h.hello()
	var added protocol.AddInputsResult
	h.ok(protocol.OpAddInputs, map[string]any{"paths": []string{abs("a.json")}}, &added)
	h.ok(protocol.OpSetMnemonic, map[string]any{"input": added.Inputs[0].ID, "mnemonic": b64("legal winner")}, nil)
	var rec protocol.RecoverResult
	h.ok(protocol.OpRecover, map[string]any{"vault": sidecartest.VaultID}, &rec)

	id := h.send(protocol.OpReveal, map[string]any{"handle": rec.ECDSA.Handle, "format": "hex"})
	<-key.revealing
	time.Sleep(300 * time.Millisecond) // the handles expire while Reveal runs
	if inner.Destroyed() != 0 {
		t.Fatal("a key was destroyed while Reveal was using it")
	}
	close(key.release)
	r := h.read()
	if r.ID != id || !r.OK {
		t.Fatalf("reveal answered %+v", r.Error)
	}
	deadline := time.Now().Add(5 * time.Second)
	for inner.LiveKeys() != 0 {
		if time.Now().After(deadline) {
			t.Fatal("keys not destroyed after the reveal finished")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// contractBreaker returns what a broken backend might: nil results, nil keys, unlisted codes and
// raw library errors.
type contractBreaker struct {
	*sidecartest.Backend
	mode string
}

func (b contractBreaker) Recover(ctx context.Context, a protocol.RecoverArgs) (*sidecar.Recovered, []protocol.Warning, error) {
	switch b.mode {
	case "nil result":
		return nil, nil, nil
	case "nil key":
		rec, w, err := b.Backend.Recover(ctx, a)
		if err == nil {
			rec.ECDSA.Key.Destroy()
			rec.ECDSA.Key = nil
		}
		return rec, w, err
	case "unlisted code":
		return nil, nil, protocol.OpError("made_up_code", "x")
	case "protocol code":
		return nil, nil, protocol.OpError(protocol.CodeBadFrame, "x")
	default:
		return nil, nil, fmt.Errorf("library failed on word %q", "zoo")
	}
}

func TestBackendContractViolationsAreInternal(t *testing.T) {
	for _, mode := range []string{"nil result", "nil key", "unlisted code", "protocol code", "raw error"} {
		t.Run(mode, func(t *testing.T) {
			inner := sidecartest.New()
			h := startWith(t, contractBreaker{Backend: inner, mode: mode}, inner, nil)
			h.hello()
			var added protocol.AddInputsResult
			h.ok(protocol.OpAddInputs, map[string]any{"paths": []string{abs("a.json")}}, &added)
			h.ok(protocol.OpSetMnemonic, map[string]any{"input": added.Inputs[0].ID, "mnemonic": b64("legal winner")}, nil)
			r := h.call(protocol.OpRecover, map[string]any{"vault": sidecartest.VaultID})
			if r.OK || r.Error.Code != protocol.CodeInternal {
				t.Fatalf("got %+v %s, want internal", r.Error, r.Result)
			}
			if strings.Contains(r.Error.Message, "zoo") {
				t.Fatal("a raw backend error's text reached the main process")
			}
			if inner.LiveKeys() != 0 {
				t.Fatal("keys of a refused result were kept")
			}
			// The session goes on.
			h.ok(protocol.OpVerify, map[string]any{}, nil)
		})
	}
}

// stuckBackend ignores cancellation in Recover until released.
type stuckBackend struct {
	*sidecartest.Backend
	release chan struct{}
	entered chan struct{}
}

func (b stuckBackend) Recover(ctx context.Context, a protocol.RecoverArgs) (*sidecar.Recovered, []protocol.Warning, error) {
	if a.Vault == sidecartest.SlowVaultID {
		close(b.entered)
		<-b.release
		return nil, nil, errors.New("released")
	}
	return b.Backend.Recover(ctx, a)
}

func TestShutdownGraceWithAStuckRequest(t *testing.T) {
	inner := sidecartest.New()
	b := stuckBackend{Backend: inner, release: make(chan struct{}), entered: make(chan struct{})}
	defer close(b.release)
	h := startWith(t, b, inner, func(c *sidecar.Config) { c.ShutdownGrace = 100 * time.Millisecond })
	h.hello()
	var added protocol.AddInputsResult
	h.ok(protocol.OpAddInputs, map[string]any{"paths": []string{abs("a.json")}}, &added)
	h.ok(protocol.OpSetMnemonic, map[string]any{"input": added.Inputs[0].ID, "mnemonic": b64("legal winner")}, nil)
	h.ok(protocol.OpRecover, map[string]any{"vault": sidecartest.VaultID}, nil)
	h.send(protocol.OpRecover, map[string]any{"vault": sidecartest.SlowVaultID})
	<-b.entered
	h.closeInput()
	h.wantExit(sidecar.ExitOK)
	if inner.Resets() != 0 {
		t.Fatal("backend reset while a request was still in it")
	}
}

// panicky panics inside Verify.
type panicky struct{ *sidecartest.Backend }

func (panicky) Verify(context.Context) ([]protocol.Vault, []protocol.Warning, error) {
	panic("backend bug")
}

func TestBackendPanicEndsSessionWithCode1(t *testing.T) {
	inner := sidecartest.New()
	h := startWith(t, panicky{inner}, inner, nil)
	h.hello()
	h.ok(protocol.OpAddInputs, map[string]any{"paths": []string{abs("a.json")}}, nil)
	r := h.call(protocol.OpVerify, map[string]any{})
	if r.OK || r.Error.Code != protocol.CodeInternal {
		t.Fatalf("got %+v", r.Error)
	}
	h.wantExit(sidecar.ExitInternal)
	if inner.Resets() != 1 {
		t.Fatal("backend not reset after a panic")
	}
}

// longErrors returns texts over the response limits.
type longErrors struct{ *sidecartest.Backend }

func (longErrors) Verify(context.Context) ([]protocol.Vault, []protocol.Warning, error) {
	w := []protocol.Warning{{Code: strings.Repeat("c", 100), Message: strings.Repeat("é", 5000)}}
	return nil, w, protocol.OpError(protocol.CodeWrongMnemonic, "%s", strings.Repeat("m", 10000))
}

func TestResponseTextsAreCapped(t *testing.T) {
	inner := sidecartest.New()
	h := startWith(t, longErrors{inner}, inner, nil)
	h.hello()
	r := h.call(protocol.OpVerify, map[string]any{})
	if r.OK || len(r.Error.Message) > protocol.MaxMessageBytes || len(r.Warnings) != 1 ||
		len(r.Warnings[0].Message) > protocol.MaxMessageBytes || len(r.Warnings[0].Code) > protocol.MaxCodeBytes {
		t.Fatalf("texts not capped: message %d, warnings %+v", len(r.Error.Message), len(r.Warnings))
	}
	// A long path in a bad_path message is capped too.
	h.opError(protocol.OpAddInputs, map[string]any{"paths": []string{strings.Repeat("a", 4096)}}, protocol.CodeBadPath)
}

// stuckExport ignores cancellation inside Export.
type stuckExportKey struct {
	sidecar.Key
	entered, release chan struct{}
}

func (k *stuckExportKey) Export(context.Context, string, string, []byte) error {
	close(k.entered)
	<-k.release
	return errors.New("released")
}

type stuckExportBackend struct {
	*sidecartest.Backend
	key *stuckExportKey
}

func (b stuckExportBackend) Recover(ctx context.Context, a protocol.RecoverArgs) (*sidecar.Recovered, []protocol.Warning, error) {
	rec, w, err := b.Backend.Recover(ctx, a)
	if err == nil {
		b.key.Key = rec.ECDSA.Key
		rec.ECDSA.Key = b.key
	}
	return rec, w, err
}

func TestShutdownGraceDestroysNothingWhileAKeyIsInUse(t *testing.T) {
	inner := sidecartest.New()
	key := &stuckExportKey{entered: make(chan struct{}), release: make(chan struct{})}
	defer close(key.release)
	h := startWith(t, stuckExportBackend{Backend: inner, key: key}, inner, func(c *sidecar.Config) { c.ShutdownGrace = 100 * time.Millisecond })
	h.hello()
	var added protocol.AddInputsResult
	h.ok(protocol.OpAddInputs, map[string]any{"paths": []string{abs("a.json")}}, &added)
	h.ok(protocol.OpSetMnemonic, map[string]any{"input": added.Inputs[0].ID, "mnemonic": b64("legal winner")}, nil)
	var rec protocol.RecoverResult
	h.ok(protocol.OpRecover, map[string]any{"vault": sidecartest.VaultID}, &rec)
	h.send(protocol.OpExport, map[string]any{"handle": rec.ECDSA.Handle, "format": "keystore_v3", "path": filepath.Join(t.TempDir(), "w.json"), "password": b64("pw")})
	<-key.entered
	h.closeInput()
	// The stand-in backend panics if a key is destroyed while another is in use.
	h.wantExit(sidecar.ExitOK)
}

// ownCancel fails with a cancellation of its own, and with a "cancelled" code it made up.
type ownCancel struct {
	*sidecartest.Backend
	opCode bool
}

func (b ownCancel) Verify(context.Context) ([]protocol.Vault, []protocol.Warning, error) {
	if b.opCode {
		return nil, nil, protocol.OpError(protocol.CodeCancelled, "cancelled")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	return nil, nil, fmt.Errorf("lib: %w", ctx.Err())
}

func TestCancelledOnlyForCancelledRequests(t *testing.T) {
	for _, opCode := range []bool{false, true} {
		inner := sidecartest.New()
		h := startWith(t, ownCancel{Backend: inner, opCode: opCode}, inner, nil)
		h.hello()
		h.opError(protocol.OpVerify, map[string]any{}, protocol.CodeInternal)
	}
}

// panicOnDestroy is a key whose Destroy panics.
type panicOnDestroy struct{ sidecar.Key }

func (panicOnDestroy) Destroy() { panic("destroy failed") }

type destroyPanics struct{ *sidecartest.Backend }

func (b destroyPanics) Recover(ctx context.Context, a protocol.RecoverArgs) (*sidecar.Recovered, []protocol.Warning, error) {
	rec, w, err := b.Backend.Recover(ctx, a)
	if err == nil {
		rec.ECDSA.Key = panicOnDestroy{rec.ECDSA.Key}
	}
	return rec, w, err
}

func TestPanicOnTheSessionGoroutineEndsWithCode1(t *testing.T) {
	inner := sidecartest.New()
	h := startWith(t, destroyPanics{inner}, inner, nil)
	h.hello()
	var added protocol.AddInputsResult
	h.ok(protocol.OpAddInputs, map[string]any{"paths": []string{abs("a.json")}}, &added)
	h.ok(protocol.OpSetMnemonic, map[string]any{"input": added.Inputs[0].ID, "mnemonic": b64("legal winner")}, nil)
	h.ok(protocol.OpRecover, map[string]any{"vault": sidecartest.VaultID}, nil)
	// verify drops the handles, so Destroy runs on the session goroutine and panics.
	h.opError(protocol.OpVerify, map[string]any{}, protocol.CodeInternal)
	h.wantExit(sidecar.ExitInternal)
	// Everything else is still cleared: the other key and the backend's phrases.
	if inner.Resets() != 1 || inner.LiveKeys() != 1 {
		t.Fatalf("after the panic: %d resets, %d live keys (only the panicking one may stay)", inner.Resets(), inner.LiveKeys())
	}
	for _, m := range inner.Mnemonics() {
		t.Fatalf("mnemonic left: %d bytes", len(m))
	}
}

// goexitBackend ends the job goroutine without returning.
type goexitBackend struct{ *sidecartest.Backend }

func (goexitBackend) Verify(context.Context) ([]protocol.Vault, []protocol.Warning, error) {
	runtime.Goexit()
	return nil, nil, nil
}

func TestGoexitInTheBackendIsAnswered(t *testing.T) {
	inner := sidecartest.New()
	h := startWith(t, goexitBackend{inner}, inner, nil)
	h.hello()
	h.opError(protocol.OpVerify, map[string]any{}, protocol.CodeInternal)
	h.wantExit(sidecar.ExitInternal)
}

// oddSecret reveals a secret the main process would refuse.
type oddSecretKey struct{ sidecar.Key }

func (oddSecretKey) Reveal(string) ([]byte, error) { return []byte("00-ff"), nil }

type oddSecretBackend struct{ *sidecartest.Backend }

func (b oddSecretBackend) Recover(ctx context.Context, a protocol.RecoverArgs) (*sidecar.Recovered, []protocol.Warning, error) {
	rec, w, err := b.Backend.Recover(ctx, a)
	if err == nil {
		rec.ECDSA.Key = oddSecretKey{rec.ECDSA.Key}
	}
	return rec, w, err
}

func TestRevealOfAnOddSecretIsInternal(t *testing.T) {
	inner := sidecartest.New()
	h := startWith(t, oddSecretBackend{inner}, inner, nil)
	h.hello()
	var added protocol.AddInputsResult
	h.ok(protocol.OpAddInputs, map[string]any{"paths": []string{abs("a.json")}}, &added)
	h.ok(protocol.OpSetMnemonic, map[string]any{"input": added.Inputs[0].ID, "mnemonic": b64("legal winner")}, nil)
	var rec protocol.RecoverResult
	h.ok(protocol.OpRecover, map[string]any{"vault": sidecartest.VaultID}, &rec)
	h.opError(protocol.OpReveal, map[string]any{"handle": rec.ECDSA.Handle, "format": "hex"}, protocol.CodeInternal)
}

func TestBadExportPaths(t *testing.T) {
	h, rec := recovered(t, nil)
	for _, p := range []string{"relative.json", `\\server\share\w.json`, "//server/share/w.json"} {
		h.opError(protocol.OpExport, map[string]any{"handle": rec.ECDSA.Handle, "format": "keystore_v3", "path": p, "password": b64("pw")}, protocol.CodeBadPath)
	}
}

// manyWarnings succeeds with more warnings than fit in a response.
type manyWarnings struct{ *sidecartest.Backend }

func (b manyWarnings) Recover(ctx context.Context, a protocol.RecoverArgs) (*sidecar.Recovered, []protocol.Warning, error) {
	rec, _, err := b.Backend.Recover(ctx, a)
	w := make([]protocol.Warning, 4200)
	for i := range w {
		w[i] = protocol.Warning{Code: "w", Message: strings.Repeat("x", 4096)}
	}
	return rec, w, err
}

func TestOversizedWarningsDoNotLoseTheResult(t *testing.T) {
	inner := sidecartest.New()
	h := startWith(t, manyWarnings{inner}, inner, nil)
	h.hello()
	var added protocol.AddInputsResult
	h.ok(protocol.OpAddInputs, map[string]any{"paths": []string{abs("a.json")}}, &added)
	h.ok(protocol.OpSetMnemonic, map[string]any{"input": added.Inputs[0].ID, "mnemonic": b64("legal winner")}, nil)
	var rec protocol.RecoverResult
	r := h.ok(protocol.OpRecover, map[string]any{"vault": sidecartest.VaultID}, &rec)
	if len(r.Warnings) != 0 || !protocol.IsID(rec.ECDSA.Handle) || inner.LiveKeys() != 2 {
		t.Fatalf("warnings %d, handle %q, live keys %d", len(r.Warnings), rec.ECDSA.Handle, inner.LiveKeys())
	}
}

// syncBuffer collects the session's log lines.
type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (w *syncBuffer) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.b.Write(p)
}

func (w *syncBuffer) String() string {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.b.String()
}

// SR-22: no secret in the log, whatever the flow, failures included.
func TestLogHoldsNoSecret(t *testing.T) {
	logs := &syncBuffer{}
	h := start(t, func(c *sidecar.Config) { c.Log = logs })
	h.hello()
	var added protocol.AddInputsResult
	h.ok(protocol.OpAddInputs, map[string]any{"paths": []string{abs("a.json")}}, &added)
	h.ok(protocol.OpSetMnemonic, map[string]any{"input": added.Inputs[0].ID, "mnemonic": b64("legal winner thank year")}, nil)
	var rec protocol.RecoverResult
	h.ok(protocol.OpRecover, map[string]any{"vault": sidecartest.VaultID}, &rec)
	h.ok(protocol.OpReveal, map[string]any{"handle": rec.ECDSA.Handle, "format": "wif_mainnet"}, nil)
	h.ok(protocol.OpExport, map[string]any{"handle": rec.ECDSA.Handle, "format": "keystore_v3", "path": filepath.Join(t.TempDir(), "w.json"), "password": b64("hunter2-password")}, nil)
	// A protocol error ends the session with a log line too.
	h.sendRaw([]byte(`{"v":1,"id":7,"op":"set_mnemonic","args":{"input":"` + added.Inputs[0].ID + `","mnemonic":"` + b64("legal winner thank year") + `","x":1}}`))
	h.fatal(protocol.CodeBadArgs)
	out := logs.String()
	if out == "" {
		t.Fatal("nothing was logged; the test would prove nothing")
	}
	for _, secret := range []string{"legal winner", b64("legal winner thank year"), "hunter2", b64("hunter2-password"),
		sidecartest.ECDSASecretHex, sidecartest.EdDSASecretHex, sidecartest.WIFMainnet} {
		if strings.Contains(out, secret) {
			t.Fatalf("the log holds a secret: %q", secret)
		}
	}
}
