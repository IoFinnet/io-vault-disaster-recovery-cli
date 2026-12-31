// Copyright (C) 2021 io finnet group, inc.
// SPDX-License-Identifier: AGPL-3.0-or-later
// Full license text available in LICENSE file in repository root.

package protocol

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"strings"
	"testing"
	"unicode/utf8"
)

// FuzzDecodeRequest feeds arbitrary bytes as a request frame (length prefix and body). Invariants:
// no panic; a frame is read only within the size limits; every error is fatal and carries a
// protocol error code; and a request that is accepted is valid JSON whose fields are all within
// their limits.
func FuzzDecodeRequest(f *testing.F) {
	seeds := []string{
		`{"v":1,"id":1,"op":"hello","args":{"versions":[1]}}`,
		`{"v":1,"id":2,"op":"add_inputs","args":{"paths":["/a/b.zip","/c.dr"]}}`,
		`{"v":1,"id":3,"op":"set_mnemonic","args":{"input":"` + testID + `","mnemonic":"YWJhbmRvbg=="}}`,
		`{"v":1,"id":4,"op":"add_key_file","args":{"path":"/k.pem"}}`,
		`{"v":1,"id":5,"op":"verify","args":{}}`,
		`{"v":1,"id":6,"op":"recover","args":{"vault":"v","requestId":"r","threshold":2}}`,
		`{"v":1,"id":7,"op":"reveal","args":{"handle":"` + testID + `","format":"hex"}}`,
		`{"v":1,"id":8,"op":"export","args":{"handle":"` + testID + `","format":"keystore_v3","path":"/w","password":"cHc="}}`,
		`{"v":1,"id":9,"op":"cancel","args":{"request":8}}`,
		`{"v":1,"id":10,"op":"reset","args":{}}`,
		`{"v":1,"id":1,"\u0069d":2}`,
		`{"a":[{"b":[{}]}]}`,
	}
	for _, s := range seeds {
		f.Add(binary.BigEndian.AppendUint32(nil, uint32(len(s))), []byte(s))
	}
	f.Add([]byte{0xff, 0xff, 0xff, 0xff}, []byte("{}"))

	codes := map[string]bool{
		CodeBadFrame: true, CodeBadJSON: true, CodeBadEnvelope: true, CodeUnsupportedVersion: true,
		CodeUnknownOp: true, CodeBadArgs: true, CodeOutOfOrder: true,
	}

	f.Fuzz(func(t *testing.T, header, body []byte) {
		in := append(append([]byte{}, header...), body...)
		raw, err := ReadFrame(bytes.NewReader(in), nil)
		if err != nil {
			return
		}
		if len(raw) < MinRequestBytes || len(raw) > MaxRequestBytes {
			t.Fatalf("read a %d-byte frame", len(raw))
		}

		req, id, perr := DecodeRequest(raw)
		if perr != nil {
			if !perr.Fatal || !codes[perr.Code] {
				t.Fatalf("decode error %v is not a protocol error", perr)
			}
			if req != nil {
				t.Fatal("request returned with an error")
			}
			return
		}
		if !json.Valid(raw) || !utf8.Valid(raw) {
			t.Fatal("accepted a body that is not valid JSON")
		}
		if id != req.ID || req.ID < 1 || req.ID > MaxRequestID {
			t.Fatalf("bad id %d / %d", id, req.ID)
		}
		checkArgs(t, req)
		req.Clear()
	})
}

func checkArgs(t *testing.T, req *Request) {
	t.Helper()
	switch a := req.Args.(type) {
	case *HelloArgs:
		if len(a.Versions) < 1 || len(a.Versions) > MaxVersions {
			t.Fatalf("%d versions", len(a.Versions))
		}
	case *AddInputsArgs:
		if len(a.Paths) < 1 || len(a.Paths) > MaxPathsPerAdd {
			t.Fatalf("%d paths", len(a.Paths))
		}
		for _, p := range a.Paths {
			checkPath(t, p)
		}
	case *SetMnemonicArgs:
		if !IsID(a.Input) || len(a.Mnemonic) < 1 || len(a.Mnemonic) > MaxMnemonicBytes || !utf8.Valid(a.Mnemonic) {
			t.Fatalf("bad set_mnemonic %q, %d bytes", a.Input, len(a.Mnemonic))
		}
	case *AddKeyFileArgs:
		checkPath(t, a.Path)
	case *VerifyArgs, *ResetArgs:
	case *RecoverArgs:
		if len(a.Vault) < 1 || len(a.Vault) > MaxVaultIDBytes || len(a.RequestID) > MaxRequestIDBytes ||
			a.Threshold < 0 || a.Threshold > MaxThreshold {
			t.Fatalf("bad recover %+v", a)
		}
	case *RevealArgs:
		if !IsID(a.Handle) || (a.Format != FormatHex && a.Format != FormatWIFMainnet && a.Format != FormatWIFTestnet) {
			t.Fatalf("bad reveal %+v", a)
		}
	case *ExportArgs:
		if !IsID(a.Handle) || a.Format != FormatKeystoreV3 || len(a.Password) < 1 || len(a.Password) > MaxPasswordBytes || !utf8.Valid(a.Password) {
			t.Fatalf("bad export %q %q", a.Handle, a.Format)
		}
		checkPath(t, a.Path)
	case *CancelArgs:
		if a.Request < 1 || a.Request > MaxRequestID {
			t.Fatalf("bad cancel %d", a.Request)
		}
	default:
		t.Fatalf("unexpected args %T for %q", req.Args, req.Op)
	}
}

func checkPath(t *testing.T, p string) {
	t.Helper()
	if len(p) < 1 || len(p) > MaxPathBytes || bytes.IndexByte([]byte(p), 0) >= 0 {
		t.Fatalf("bad path %q", p)
	}
}

// FuzzScan checks the request scanner against encoding/json. Invariants: no panic; whatever the
// scanner accepts is valid JSON to encoding/json; valid JSON is refused only for one of the
// protocol's own rules (not an object, depth, duplicate keys, lone surrogates, invalid UTF-8); and
// every string the scanner unescapes reads the same as encoding/json reads it.
func FuzzScan(f *testing.F) {
	f.Add([]byte(`{"a":"x\u00e9\ud83d\ude00\n","b":[1,-0.5e+3,true,false,null],"c":{}}`))
	f.Add([]byte(`{"\u0069d":1}`))
	f.Add([]byte(`{"a":"\ud800"}`))
	f.Add([]byte(`{"a":[{"b":[{}]}]}`))
	f.Fuzz(func(t *testing.T, body []byte) {
		n, err := scan(body)
		if err != nil {
			if json.Valid(body) {
				ok := false
				for _, why := range []string{"not a JSON object", "nesting deeper", "duplicate key", "lone UTF-16 surrogate", "not valid UTF-8"} {
					if strings.Contains(err.Message, why) {
						ok = true
					}
				}
				if !ok {
					t.Fatalf("valid JSON %q refused: %s", body, err.Message)
				}
			}
			return
		}
		if !json.Valid(body) {
			t.Fatalf("scanner accepted invalid JSON %q", body)
		}
		var walk func(n node)
		walk = func(n node) {
			switch n.kind {
			case kindString:
				got, ok := unescape(n)
				if !ok {
					return
				}
				var want string
				if err := json.Unmarshal(n.raw, &want); err != nil || got != want {
					t.Fatalf("string %q: scanner %q, encoding/json %q (%v)", n.raw, got, want, err)
				}
			case kindObject:
				for _, m := range n.members {
					walk(m.val)
				}
			case kindArray:
				for _, e := range n.elems {
					walk(e)
				}
			}
		}
		walk(n)
	})
}
