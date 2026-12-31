// Copyright (C) 2021 io finnet group, inc.
// SPDX-License-Identifier: AGPL-3.0-or-later
// Full license text available in LICENSE file in repository root.

// Package sidecar runs one session of the sidecar protocol (docs/sidecar-protocol.md) on a pair of
// streams: it reads requests, enforces the session rules (hello first, consecutive ids, one request
// at a time, handles that expire) and hands the work to a Backend.
package sidecar

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log"
	"path/filepath"
	"strings"
	"time"

	"github.com/IoFinnet/io-vault-disaster-recovery-cli/internal/sidecar/protocol"
)

// Exit codes.
const (
	ExitOK       = 0
	ExitInternal = 1
	ExitProtocol = 2
)

// Default timeouts, as in docs/sidecar-protocol.md.
const (
	DefaultBodyTimeout = 10 * time.Second
	DefaultIdleTimeout = 15 * time.Minute
	DefaultHandleTTL   = 5 * time.Minute

	// DefaultShutdownGrace is how long the session waits, on its way out, for a running request
	// to see the cancellation.
	DefaultShutdownGrace = 5 * time.Second
)

// Config is what Run needs.
type Config struct {
	// In carries requests: the sidecar's stdin.
	In io.Reader

	// Out carries responses: the sidecar's stdout. Nothing else may write to it; a sidecar binary
	// gets it from TakeStdout.
	Out io.Writer

	// Log takes diagnostic lines, never secrets: stderr. Nil discards them.
	Log io.Writer

	Backend Backend

	// Tool is the recovery tool's version, sent in the hello result.
	Tool string

	// Zero values take the defaults above. Tests shorten them.
	BodyTimeout   time.Duration
	IdleTimeout   time.Duration
	HandleTTL     time.Duration
	ShutdownGrace time.Duration
}

// readEvent is what the reader goroutine reports: a frame length was accepted (header), a whole
// frame arrived (body), or reading stopped (err).
type readEvent struct {
	header bool
	body   []byte
	err    error
}

// job is the request being worked on.
type job struct {
	id     uint32
	op     string
	cancel context.CancelFunc
}

// jobResult is a finished request, sent back to the session loop, which alone writes responses
// and owns the session state.
type jobResult struct {
	id           uint32
	op           string
	panicked     bool
	ctxCancelled bool // the request's context was cancelled by a cancel or by shutdown
	result       any
	recovered    *Recovered
	secret       []byte // reveal's answer; overwritten once written
	warnings     []protocol.Warning
	err          error
}

type handle struct {
	key     Key
	expires time.Time
}

type session struct {
	cfg  Config
	log  *log.Logger
	base context.Context

	helloDone bool
	lastID    uint32
	// answering is the id of the request whose answer is being prepared on the loop goroutine, so
	// a panic there can still answer it.
	answering uint32
	running   *job
	jobDone   chan jobResult

	handles      map[string]*handle
	handleTimer  *time.Timer
	handleExpiry <-chan time.Time
	// expirePending is set when the handles expire while a request runs: a reveal or export may be
	// using a key, so they are dropped once it finishes.
	expirePending bool
}

// Run runs one session until stdin closes, the session goes idle, or a protocol error, and
// returns the process exit code. Every secret the session holds is overwritten before it returns,
// unless a running request does not stop within a few seconds of being cancelled; the process
// exits right after, which frees the memory either way.
func Run(cfg Config) int {
	if cfg.BodyTimeout == 0 {
		cfg.BodyTimeout = DefaultBodyTimeout
	}
	if cfg.IdleTimeout == 0 {
		cfg.IdleTimeout = DefaultIdleTimeout
	}
	if cfg.HandleTTL == 0 {
		cfg.HandleTTL = DefaultHandleTTL
	}
	if cfg.ShutdownGrace == 0 {
		cfg.ShutdownGrace = DefaultShutdownGrace
	}
	logOut := cfg.Log
	if logOut == nil {
		logOut = io.Discard
	}
	base, stop := context.WithCancel(context.Background())
	defer stop()
	s := &session{
		cfg:     cfg,
		log:     log.New(logOut, "sidecar: ", log.LstdFlags),
		base:    base,
		jobDone: make(chan jobResult, 1),
		handles: map[string]*handle{},
	}
	return s.loop()
}

// loop runs the session. A panic on this goroutine can only come from the backend (Key.Destroy is
// called here); it is answered like one on a job goroutine: internal, then exit code 1.
func (s *session) loop() (code int) {
	defer func() {
		if p := recover(); p != nil {
			s.log.Printf("the recovery engine failed")
			if s.answering != 0 {
				_ = protocol.WriteFrame(s.cfg.Out, protocol.EncodeError(s.answering, protocol.OpError(protocol.CodeInternal, "internal error in the recovery engine"), nil))
			}
			s.shutdown()
			code = ExitInternal
		}
	}()
	events := make(chan readEvent)
	stopReading := make(chan struct{})
	defer close(stopReading)
	go func() {
		send := func(ev readEvent) bool {
			select {
			case events <- ev:
				return true
			case <-stopReading:
				clear(ev.body)
				return false
			}
		}
		for {
			body, err := protocol.ReadFrame(s.cfg.In, func() { send(readEvent{header: true}) })
			if err != nil {
				send(readEvent{err: err})
				return
			}
			if !send(readEvent{body: body}) {
				return
			}
		}
	}()

	idle := time.NewTimer(s.cfg.IdleTimeout)
	defer idle.Stop()
	var bodyTimer <-chan time.Time

	// onEvent handles what the reader reports. done reports that the session is over.
	onEvent := func(ev readEvent) (int, bool) {
		switch {
		case ev.header:
			bodyTimer = time.After(s.cfg.BodyTimeout)
			idle.Reset(s.cfg.IdleTimeout)
		case ev.err != nil:
			var pe *protocol.Error
			if errors.As(ev.err, &pe) {
				return s.fatal(0, pe), true
			}
			// stdin closed or failed, possibly inside a frame: the main process is gone or done.
			s.log.Printf("input closed: %v", ev.err)
			s.shutdown()
			return ExitOK, true
		default:
			bodyTimer = nil
			idle.Reset(s.cfg.IdleTimeout)
			// answering is cleared only on a normal return; a deferred clear would run before the
			// loop's recover while a panic unwinds.
			code, done := s.handleFrame(ev.body)
			s.answering = 0
			return code, done
		}
		return 0, false
	}

	for {
		select {
		case ev := <-events:
			if code, done := onEvent(ev); done {
				return code
			}

		case <-bodyTimer:
			// The body may have arrived just as the timer fired; select picks either at random.
			select {
			case ev := <-events:
				if code, done := onEvent(ev); done {
					return code
				}
				continue
			default:
			}
			return s.fatal(0, protocol.ProtocolError(protocol.CodeBadFrame, "request body did not arrive within %s", s.cfg.BodyTimeout))

		case r := <-s.jobDone:
			s.running = nil
			idle.Reset(s.cfg.IdleTimeout)
			err := s.finish(r)
			s.answering = 0
			if r.panicked {
				s.log.Printf("request %d: the recovery engine failed", r.id)
				s.shutdown()
				return ExitInternal
			}
			if s.expirePending {
				s.dropHandles()
			}
			if err != nil {
				// stdout failed: the main process is gone, as when stdin closes.
				s.log.Printf("writing a response failed: %v", err)
				s.shutdown()
				return ExitOK
			}

		case <-s.handleExpiry:
			s.handleExpiry = nil
			if s.running != nil {
				s.expirePending = true
				continue
			}
			s.dropHandles()

		case <-idle.C:
			if s.running != nil {
				idle.Reset(s.cfg.IdleTimeout)
				continue
			}
			s.log.Printf("no request for %s, exiting", s.cfg.IdleTimeout)
			s.shutdown()
			return ExitOK
		}
	}
}

// handleFrame decodes one request and acts on it. done reports that the session is over.
func (s *session) handleFrame(body []byte) (code int, done bool) {
	req, id, perr := protocol.DecodeRequest(body)
	clear(body)
	if perr != nil {
		return s.fatal(id, perr), true
	}
	s.answering = req.ID
	// Until the request is handed to a job (which clears it when done), clear it on every way out,
	// a panic in a Key.Destroy included.
	handedOff := false
	defer func() {
		if !handedOff {
			req.Clear()
		}
	}()
	// Ids go up by exactly one, so "a request that was never sent" is just an id above the last.
	if req.ID != s.lastID+1 {
		req.Clear()
		return s.fatal(req.ID, protocol.ProtocolError(protocol.CodeBadEnvelope, "request id %d does not follow %d", req.ID, s.lastID)), true
	}
	previousID := s.lastID
	s.lastID = req.ID

	if req.Op == protocol.OpCancel {
		target := req.Args.(*protocol.CancelArgs).Request
		// The main process cannot know whether the request it cancels has finished: its answer may
		// already be in the pipe. A cancel for an earlier request that is no longer running is
		// therefore answered false, not refused. Only a request that was never sent is an error.
		if target > previousID {
			return s.fatal(req.ID, protocol.ProtocolError(protocol.CodeOutOfOrder, "cancel names request %d, which was never sent", target)), true
		}
		if s.running == nil || s.running.id != target {
			return s.writeOrExit(s.writeResult(req.ID, protocol.CancelResult{Cancelled: false}, nil))
		}
		s.running.cancel()
		return s.writeOrExit(s.writeResult(req.ID, protocol.CancelResult{Cancelled: true}, nil))
	}
	if s.running != nil {
		req.Clear()
		return s.fatal(req.ID, protocol.ProtocolError(protocol.CodeOutOfOrder, "%s sent while request %d is running", req.Op, s.running.id)), true
	}
	if !s.helloDone {
		if req.Op != protocol.OpHello {
			req.Clear()
			return s.fatal(req.ID, protocol.ProtocolError(protocol.CodeOutOfOrder, "the first request must be hello, not %s", req.Op)), true
		}
		return s.hello(req)
	}
	if req.Op == protocol.OpHello {
		return s.fatal(req.ID, protocol.ProtocolError(protocol.CodeOutOfOrder, "hello was already sent")), true
	}

	switch req.Op {
	case protocol.OpAddInputs, protocol.OpSetMnemonic, protocol.OpAddKeyFile, protocol.OpVerify, protocol.OpReset, protocol.OpRecover:
		// A handle never outlives the inputs it came from, and a new recover replaces the last.
		s.dropHandles()
	}

	if perr := checkPaths(req); perr != nil {
		req.Clear()
		return s.writeOrExit(s.writeError(req.ID, perr, nil))
	}

	var key Key
	switch a := req.Args.(type) {
	case *protocol.RevealArgs:
		key = s.lookup(a.Handle)
	case *protocol.ExportArgs:
		key = s.lookup(a.Handle)
	}
	if (req.Op == protocol.OpReveal || req.Op == protocol.OpExport) && key == nil {
		req.Clear()
		return s.writeOrExit(s.writeError(req.ID, protocol.OpError(protocol.CodeUnknownHandle, "the key is no longer available; recover the vault again"), nil))
	}

	handedOff = true
	s.start(req, key)
	return 0, false
}

// hello agrees on the version: the highest one both sides speak, which can only be 1 here.
func (s *session) hello(req *protocol.Request) (int, bool) {
	for _, v := range req.Args.(*protocol.HelloArgs).Versions {
		if v == protocol.Version {
			s.helloDone = true
			return s.writeOrExit(s.writeResult(req.ID, protocol.HelloResult{
				Version:          protocol.Version,
				Tool:             s.cfg.Tool,
				MaxRequestBytes:  protocol.MaxRequestBytes,
				MaxResponseBytes: protocol.MaxResponseBytes,
			}, nil))
		}
	}
	return s.fatal(req.ID, protocol.ProtocolError(protocol.CodeUnsupportedVersion, "none of the offered versions is supported; this sidecar speaks version %d", protocol.Version)), true
}

// start runs a request on its own goroutine, so a cancel can be read while it works.
func (s *session) start(req *protocol.Request, key Key) {
	ctx, cancel := context.WithCancel(s.base)
	s.running = &job{id: req.ID, op: req.Op, cancel: cancel}
	b := s.cfg.Backend
	go func() {
		defer cancel()
		defer req.Clear()
		r := jobResult{id: req.ID, op: req.Op}
		sent := false
		defer func() {
			// A panic in the backend, or the goroutine ending early (runtime.Goexit), is answered
			// as internal and ends the session with code 1: the backend's state can no longer be
			// trusted. Without this the Go runtime would exit with code 2, which means a protocol
			// error, and clear nothing; or the request would never be answered.
			p := recover()
			if p == nil && sent {
				return
			}
			clear(r.secret)
			destroyRecovered(r.recovered)
			s.jobDone <- jobResult{id: req.ID, op: req.Op, panicked: true, err: errors.New("engine failure")}
		}()
		switch a := req.Args.(type) {
		case *protocol.AddInputsArgs:
			var inputs []protocol.Input
			inputs, r.warnings, r.err = b.AddInputs(ctx, a.Paths)
			r.result = protocol.AddInputsResult{Inputs: nonNil(inputs)}
		case *protocol.SetMnemonicArgs:
			r.err = b.SetMnemonic(ctx, a.Input, a.Mnemonic)
		case *protocol.AddKeyFileArgs:
			var id string
			id, r.err = b.AddKeyFile(ctx, a.Path)
			r.result = protocol.AddKeyFileResult{ID: id}
		case *protocol.VerifyArgs:
			var vaults []protocol.Vault
			vaults, r.warnings, r.err = b.Verify(ctx)
			r.result = protocol.VerifyResult{Vaults: nonNil(vaults)}
		case *protocol.RecoverArgs:
			r.recovered, r.warnings, r.err = b.Recover(ctx, *a)
		case *protocol.RevealArgs:
			r.secret, r.err = key.Reveal(a.Format)
		case *protocol.ExportArgs:
			r.err = key.Export(ctx, a.Format, a.Path, a.Password)
			r.result = protocol.ExportResult{Path: a.Path}
		case *protocol.ResetArgs:
			b.Reset()
		default:
			r.err = fmt.Errorf("no handler for %s", req.Op)
		}
		// A request the backend finished is answered with its result even if a cancel came in
		// meanwhile: the work is done (an input added, a file written). The backend returns
		// ctx.Err() when it stopped early.
		r.ctxCancelled = ctx.Err() != nil
		sent = true
		s.jobDone <- r
	}()
}

// finish answers a finished request.
func (s *session) finish(r jobResult) error {
	s.answering = r.id
	if r.err != nil {
		clear(r.secret)
		destroyRecovered(r.recovered)
		return s.writeError(r.id, toOpError(r.err, r.ctxCancelled), r.warnings)
	}
	switch {
	case r.op == protocol.OpReveal && len(r.secret) == 0,
		r.op == protocol.OpRecover && (r.recovered == nil || r.recovered.ECDSA.Key == nil || (r.recovered.EdDSA != nil && r.recovered.EdDSA.Key == nil)):
		// The backend broke its contract; answer an error rather than an empty success.
		clear(r.secret)
		destroyRecovered(r.recovered)
		return s.writeError(r.id, protocol.OpError(protocol.CodeInternal, "the recovery engine returned no result"), nil)
	case r.secret != nil:
		body, err := protocol.EncodeSecret(r.id, r.secret)
		clear(r.secret)
		if err != nil {
			return s.writeError(r.id, protocol.OpError(protocol.CodeInternal, "the key could not be encoded"), nil)
		}
		err = protocol.WriteFrame(s.cfg.Out, body)
		clear(body)
		return err
	case r.recovered != nil:
		res := s.issueHandles(r.recovered)
		body, err := protocol.EncodeResult(r.id, res, r.warnings)
		if err == nil && len(body) > protocol.MaxResponseBytes && len(r.warnings) > 0 {
			body, err = protocol.EncodeResult(r.id, res, nil)
		}
		if err != nil || len(body) > protocol.MaxResponseBytes {
			// The handles would never reach the main process; do not keep their keys.
			s.dropHandles()
			return s.writeError(r.id, protocol.OpError(protocol.CodeInternal, "the recovery result could not be sent"), nil)
		}
		return protocol.WriteFrame(s.cfg.Out, body)
	default:
		return s.writeResult(r.id, r.result, r.warnings)
	}
}

// issueHandles puts a vault's keys behind fresh handles and returns the public result.
func (s *session) issueHandles(rec *Recovered) protocol.RecoverResult {
	func() {
		defer func() {
			if p := recover(); p != nil {
				destroyRecovered(rec) // the new keys never got a handle; do not leave them behind
				panic(p)
			}
		}()
		s.dropHandles()
	}()
	expires := time.Now().Add(s.cfg.HandleTTL)
	res := protocol.RecoverResult{
		Vault:            rec.Vault,
		Threshold:        rec.Threshold,
		ExpiresInSeconds: int(s.cfg.HandleTTL / time.Second),
		ECDSA: protocol.ECDSAKey{
			Handle:          s.addHandle(rec.ECDSA.Key, expires),
			PublicKey:       rec.ECDSA.PublicKey,
			EthereumAddress: rec.ECDSA.EthereumAddress,
		},
	}
	if rec.EdDSA != nil {
		res.EdDSA = &protocol.EdDSAKey{
			Handle:        s.addHandle(rec.EdDSA.Key, expires),
			PublicKey:     rec.EdDSA.PublicKey,
			XRPLAddress:   rec.EdDSA.XRPLAddress,
			SolanaAddress: rec.EdDSA.SolanaAddress,
		}
	}
	s.handleTimer = time.NewTimer(s.cfg.HandleTTL)
	s.handleExpiry = s.handleTimer.C
	return res
}

func (s *session) addHandle(k Key, expires time.Time) string {
	h := newID()
	s.handles[h] = &handle{key: k, expires: expires}
	return h
}

// lookup returns the key behind a live handle, or nil.
func (s *session) lookup(h string) Key {
	e, ok := s.handles[h]
	if !ok {
		return nil
	}
	if !time.Now().Before(e.expires) {
		s.dropHandles()
		return nil
	}
	return e.key
}

// dropHandles destroys every recovered key. It is only called when no request is running, so no
// Reveal or Export is using a key.
func (s *session) dropHandles() {
	s.expirePending = false
	if s.handleTimer != nil {
		s.handleTimer.Stop()
		s.handleTimer, s.handleExpiry = nil, nil
	}
	failed := false
	for h, e := range s.handles {
		// Off the map first, so a key whose Destroy panics is not tried again.
		delete(s.handles, h)
		failed = !destroyKey(e.key) || failed
	}
	if failed {
		// Every other key has been destroyed. End the session as for any engine failure.
		panic(errEngineFailure)
	}
}

// errEngineFailure is the panic dropHandles raises once every key has been tried.
var errEngineFailure = errors.New("a key could not be destroyed")

// destroyKey destroys one key and reports whether it did so without panicking.
func destroyKey(k Key) (ok bool) {
	defer func() {
		if recover() != nil {
			ok = false
		}
	}()
	k.Destroy()
	return true
}

// shutdown cancels the running request, waits briefly for it, and overwrites every secret.
func (s *session) shutdown() {
	if s.running != nil {
		s.running.cancel()
		select {
		case r := <-s.jobDone:
			clear(r.secret)
			destroyRecovered(r.recovered)
			s.running = nil
		case <-time.After(s.cfg.ShutdownGrace):
			// The backend and its keys are never called from two goroutines at once, and the
			// request may still be inside one of them, so nothing is reset or destroyed here. The
			// process exits right after; its memory is released with it.
			s.log.Printf("request %d did not stop; exiting without clearing", s.running.id)
			return
		}
	}
	// Each step runs even if the one before panicked: the backend still holds phrases and keys.
	func() {
		defer func() {
			if recover() != nil {
				s.log.Printf("destroying a recovered key failed")
			}
		}()
		s.dropHandles()
	}()
	func() {
		defer func() {
			if recover() != nil {
				s.log.Printf("clearing the recovery engine failed")
			}
		}()
		s.cfg.Backend.Reset()
	}()
}

// fatal answers a protocol error, overwrites every secret and returns ExitProtocol.
func (s *session) fatal(id uint32, e *protocol.Error) int {
	s.log.Printf("protocol error: %s", e.Code)
	if err := protocol.WriteFrame(s.cfg.Out, protocol.EncodeError(id, e, nil)); err != nil {
		s.log.Printf("writing the error failed: %v", err)
	}
	s.shutdown()
	return ExitProtocol
}

func (s *session) writeOrExit(err error) (int, bool) {
	if err != nil {
		// stdout failed: the main process is gone, as when stdin closes.
		s.log.Printf("writing a response failed: %v", err)
		s.shutdown()
		return ExitOK, true
	}
	return 0, false
}

func (s *session) writeResult(id uint32, result any, warnings []protocol.Warning) error {
	body, err := protocol.EncodeResult(id, result, warnings)
	if err == nil && len(body) > protocol.MaxResponseBytes && len(warnings) > 0 {
		// The warnings are what can grow without bound; the result itself is worth more.
		body, err = protocol.EncodeResult(id, result, nil)
	}
	if err != nil {
		return s.writeError(id, protocol.OpError(protocol.CodeInternal, "the result could not be encoded"), nil)
	}
	if len(body) > protocol.MaxResponseBytes {
		return s.writeError(id, protocol.OpError(protocol.CodeInternal, "the result is larger than %d bytes", protocol.MaxResponseBytes), nil)
	}
	return protocol.WriteFrame(s.cfg.Out, body)
}

func (s *session) writeError(id uint32, e *protocol.Error, warnings []protocol.Warning) error {
	body := protocol.EncodeError(id, e, warnings)
	if len(body) > protocol.MaxResponseBytes {
		body = protocol.EncodeError(id, e, nil)
	}
	return protocol.WriteFrame(s.cfg.Out, body)
}

// toOpError turns a backend error into an operation error. Only a *protocol.Error with a listed
// operation code reaches the main process with its own text; the text of any other error is not
// sent or logged, since a library's error may quote its input. `cancelled` is answered only when
// the request was cancelled: the main process treats it as a broken sidecar otherwise.
func toOpError(err error, cancelled bool) *protocol.Error {
	var pe *protocol.Error
	if errors.As(err, &pe) && !pe.Fatal && protocol.IsOperationCode(pe.Code) && pe.Code != protocol.CodeCancelled {
		return &protocol.Error{Code: pe.Code, Message: pe.Message}
	}
	if cancelled && (errors.Is(err, context.Canceled) || (pe != nil && pe.Code == protocol.CodeCancelled)) {
		return protocol.OpError(protocol.CodeCancelled, "cancelled")
	}
	return protocol.OpError(protocol.CodeInternal, "internal error in the recovery engine")
}

// checkPaths refuses relative paths and network paths before the backend sees them (SR-24). The
// backend still checks that each one is a regular, readable file.
func checkPaths(req *protocol.Request) *protocol.Error {
	var paths []string
	switch a := req.Args.(type) {
	case *protocol.AddInputsArgs:
		paths = a.Paths
	case *protocol.AddKeyFileArgs:
		paths = []string{a.Path}
	case *protocol.ExportArgs:
		paths = []string{a.Path}
	}
	for _, p := range paths {
		if err := checkLocalPath(p); err != nil {
			return protocol.OpError(protocol.CodeBadPath, "%s: %s", filepath.Base(p), err)
		}
	}
	return nil
}

func checkLocalPath(p string) error {
	// UNC paths (\\server\share, //server/share), Windows device and NT namespace paths (\\?\,
	// \\.\, \??\), on every OS, so the check does not depend on where the tests run. The
	// backend checks the rest at run time, mapped network drives included (BONY-3618).
	if len(p) >= 2 && isSep(p[0]) && isSep(p[1]) {
		return errors.New("network and device paths are not accepted")
	}
	if strings.HasPrefix(p, `\??\`) {
		return errors.New("network and device paths are not accepted")
	}
	if !filepath.IsAbs(p) {
		return errors.New("the path is not absolute")
	}
	return nil
}

func isSep(c byte) bool { return c == '/' || c == '\\' }

func destroyRecovered(r *Recovered) {
	if r == nil {
		return
	}
	if r.ECDSA.Key != nil {
		destroyKey(r.ECDSA.Key)
	}
	if r.EdDSA != nil && r.EdDSA.Key != nil {
		destroyKey(r.EdDSA.Key)
	}
}

func nonNil[T any](s []T) []T {
	if s == nil {
		return []T{}
	}
	return s
}

// newID returns 16 random bytes in hex: an input id, a key file id or a handle.
func newID() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		// crypto/rand does not fail on supported platforms (Go 1.24+ panics inside Read instead).
		panic(err)
	}
	return hex.EncodeToString(b[:])
}

// NewID is newID for backends, which use the same form for input and key file ids.
func NewID() string { return newID() }
