// Copyright (C) 2021 io finnet group, inc.
// SPDX-License-Identifier: AGPL-3.0-or-later
// Full license text available in LICENSE file in repository root.

package protocol

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
)

// HeaderBytes is the size of a frame's length prefix.
const HeaderBytes = 4

// ErrClosed is returned (or wrapped) by ReadFrame when the stream ends.
var ErrClosed = errors.New("stream closed")

// ReadFrame reads one request frame: a big-endian uint32 length, then that many bytes. The length
// is checked against [MinRequestBytes, MaxRequestBytes] before the body is allocated. onHeader,
// if not nil, is called once the length has been read and accepted, before the body is read, so
// the caller can time the body.
//
// A stream that ends returns an error wrapping ErrClosed, also when it ends inside a frame: the
// main process went away, which is not a protocol error. A length out of range is a bad_frame
// protocol error. Other read errors are returned as they are.
func ReadFrame(r io.Reader, onHeader func()) ([]byte, error) {
	var hdr [HeaderBytes]byte
	if n, err := io.ReadFull(r, hdr[:]); err != nil {
		switch {
		case n == 0 && errors.Is(err, io.EOF):
			return nil, ErrClosed
		case errors.Is(err, io.ErrUnexpectedEOF):
			return nil, fmt.Errorf("%w inside a frame length", ErrClosed)
		default:
			return nil, err
		}
	}
	n := binary.BigEndian.Uint32(hdr[:])
	if n < MinRequestBytes || n > MaxRequestBytes {
		return nil, ProtocolError(CodeBadFrame, "request length %d is outside %d to %d bytes", n, MinRequestBytes, MaxRequestBytes)
	}
	if onHeader != nil {
		onHeader()
	}
	body := make([]byte, n)
	if _, err := io.ReadFull(r, body); err != nil {
		clear(body)
		if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
			return nil, fmt.Errorf("%w inside a %d-byte request", ErrClosed, n)
		}
		return nil, err
	}
	return body, nil
}

// WriteFrame writes one response frame. The body must not be larger than MaxResponseBytes. The
// length and body go out in a single Write, so a frame is never interleaved with another writer's
// output on the same stream.
func WriteFrame(w io.Writer, body []byte) error {
	if len(body) > MaxResponseBytes {
		return errors.New("response larger than the frame limit")
	}
	buf := make([]byte, HeaderBytes+len(body))
	binary.BigEndian.PutUint32(buf, uint32(len(body)))
	copy(buf[HeaderBytes:], body)
	_, err := w.Write(buf)
	clear(buf)
	return err
}
