// Copyright (C) 2021 io finnet group, inc.
// SPDX-License-Identifier: AGPL-3.0-or-later
// Full license text available in LICENSE file in repository root.

package protocol

import (
	"bytes"
	"encoding/binary"
	"errors"
	"testing"
)

func frame(n uint32, body []byte) []byte {
	b := binary.BigEndian.AppendUint32(nil, n)
	return append(b, body...)
}

func TestReadFrame(t *testing.T) {
	body := []byte(`{"v":1}`)
	headerSeen := false
	got, err := ReadFrame(bytes.NewReader(frame(uint32(len(body)), body)), func() { headerSeen = true })
	if err != nil || !bytes.Equal(got, body) || !headerSeen {
		t.Fatalf("got %q, %v, header seen %v", got, err, headerSeen)
	}

	if _, err := ReadFrame(bytes.NewReader(nil), nil); !errors.Is(err, ErrClosed) {
		t.Errorf("empty stream: %v", err)
	}

	bad := []struct {
		name string
		in   []byte
	}{
		{"zero length", frame(0, nil)},
		{"one byte", frame(1, []byte("{"))},
		{"over the limit", frame(MaxRequestBytes+1, nil)},
		{"huge", frame(0xffffffff, nil)},
	}
	for _, c := range bad {
		headerSeen := false
		_, err := ReadFrame(bytes.NewReader(c.in), func() { headerSeen = true })
		var pe *Error
		if !errors.As(err, &pe) || pe.Code != CodeBadFrame || !pe.Fatal {
			t.Errorf("%s: got %v", c.name, err)
		}
		if c.name == "over the limit" || c.name == "huge" || c.name == "zero length" {
			if headerSeen {
				t.Errorf("%s: onHeader called for a refused length", c.name)
			}
		}
	}
}

func TestReadFrameClosedInside(t *testing.T) {
	for name, in := range map[string][]byte{
		"inside the length": {0, 0},
		"inside the body":   frame(10, []byte("{}")),
	} {
		if _, err := ReadFrame(bytes.NewReader(in), nil); !errors.Is(err, ErrClosed) {
			t.Errorf("%s: got %v, want ErrClosed", name, err)
		}
	}
}

func TestWriteFrame(t *testing.T) {
	var buf bytes.Buffer
	if err := WriteFrame(&buf, []byte(`{"ok":true}`)); err != nil {
		t.Fatal(err)
	}
	want := frame(11, []byte(`{"ok":true}`))
	if !bytes.Equal(buf.Bytes(), want) {
		t.Fatalf("got %q", buf.Bytes())
	}
	if err := WriteFrame(&buf, make([]byte, MaxResponseBytes+1)); err == nil {
		t.Fatal("oversized response written")
	}
}
