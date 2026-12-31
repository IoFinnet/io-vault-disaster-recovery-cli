// Copyright (C) 2021 io finnet group, inc.
// SPDX-License-Identifier: AGPL-3.0-or-later
// Full license text available in LICENSE file in repository root.

package protocol

import (
	"encoding/base64"
	"encoding/json"
	"reflect"
	"strings"
	"testing"
	"unicode/utf8"
)

const testID = "0123456789abcdef0123456789abcdef"

func b64(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }

func TestDecodeRequestValid(t *testing.T) {
	cases := []struct {
		body string
		want *Request
	}{
		{`{"v":1,"id":1,"op":"hello","args":{"versions":[1,2]}}`,
			&Request{ID: 1, Op: OpHello, Args: &HelloArgs{Versions: []int{1, 2}}}},
		{`{"v":1,"id":2,"op":"add_inputs","args":{"paths":["/a/b.zip","C:\\x\\y.json"]}}`,
			&Request{ID: 2, Op: OpAddInputs, Args: &AddInputsArgs{Paths: []string{"/a/b.zip", `C:\x\y.json`}}}},
		{`{"v":1,"id":3,"op":"set_mnemonic","args":{"input":"` + testID + `","mnemonic":"` + b64("abandon ability") + `"}}`,
			&Request{ID: 3, Op: OpSetMnemonic, Args: &SetMnemonicArgs{Input: testID, Mnemonic: []byte("abandon ability")}}},
		{`{"v":1,"id":4,"op":"add_key_file","args":{"path":"/k.pem"}}`,
			&Request{ID: 4, Op: OpAddKeyFile, Args: &AddKeyFileArgs{Path: "/k.pem"}}},
		{`{"v":1,"id":5,"op":"verify","args":{}}`,
			&Request{ID: 5, Op: OpVerify, Args: &VerifyArgs{}}},
		{`{"v":1,"id":6,"op":"recover","args":{"vault":"cm3abc"}}`,
			&Request{ID: 6, Op: OpRecover, Args: &RecoverArgs{Vault: "cm3abc"}}},
		{`{"v":1,"id":7,"op":"recover","args":{"vault":"cm3abc","requestId":"r-1","threshold":3}}`,
			&Request{ID: 7, Op: OpRecover, Args: &RecoverArgs{Vault: "cm3abc", RequestID: "r-1", Threshold: 3}}},
		{`{"v":1,"id":8,"op":"reveal","args":{"handle":"` + testID + `","format":"wif_testnet"}}`,
			&Request{ID: 8, Op: OpReveal, Args: &RevealArgs{Handle: testID, Format: FormatWIFTestnet}}},
		{`{"v":1,"id":9,"op":"export","args":{"handle":"` + testID + `","format":"keystore_v3","path":"/w.json","password":"` + b64("pw") + `"}}`,
			&Request{ID: 9, Op: OpExport, Args: &ExportArgs{Handle: testID, Format: FormatKeystoreV3, Path: "/w.json", Password: []byte("pw")}}},
		{`{"v":1,"id":10,"op":"cancel","args":{"request":9}}`,
			&Request{ID: 10, Op: OpCancel, Args: &CancelArgs{Request: 9}}},
		{`{"v":1,"id":2147483647,"op":"reset","args":{}}`,
			&Request{ID: MaxRequestID, Op: OpReset, Args: &ResetArgs{}}},
		// Key order and whitespace do not matter.
		{" {\n\t\"args\" : {} , \"op\":\"reset\",\"id\":11,\"v\":1 } \n",
			&Request{ID: 11, Op: OpReset, Args: &ResetArgs{}}},
		// Escapes in ordinary strings are fine.
		{`{"v":1,"id":12,"op":"add_key_file","args":{"path":"/k\u00e9y.pem"}}`,
			&Request{ID: 12, Op: OpAddKeyFile, Args: &AddKeyFileArgs{Path: "/kéy.pem"}}},
		// A surrogate pair is one character.
		{`{"v":1,"id":13,"op":"add_key_file","args":{"path":"/k\ud83d\ude00.pem"}}`,
			&Request{ID: 13, Op: OpAddKeyFile, Args: &AddKeyFileArgs{Path: "/k\U0001F600.pem"}}},
		{`{"v":1,"id":14,"op":"add_key_file","args":{"path":"/a\"b\\c\/de"}}`,
			&Request{ID: 14, Op: OpAddKeyFile, Args: &AddKeyFileArgs{Path: "/a\"b\\c/de"}}},
		{`{"\u0076":1,"id":15,"op":"reset","args":{}}`,
			&Request{ID: 15, Op: OpReset, Args: &ResetArgs{}}},
	}
	for _, c := range cases {
		got, id, err := DecodeRequest([]byte(c.body))
		if err != nil {
			t.Errorf("%s: %v", c.body, err)
			continue
		}
		if id != c.want.ID || !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s:\n got %#v (id %d)\nwant %#v", c.body, got, id, c.want)
		}
	}
}

func TestDecodeRequestInvalid(t *testing.T) {
	long := strings.Repeat("a", MaxPathBytes+1)
	cases := []struct {
		body   string
		code   string
		wantID uint32
	}{
		// Structure.
		{"\xff{}", CodeBadJSON, 0},
		{``, CodeBadJSON, 0},
		{`[]`, CodeBadJSON, 0},
		{`"x"`, CodeBadJSON, 0},
		{`{"v":1,"id":1,"op":"reset","args":{}} {}`, CodeBadJSON, 0},
		{`{"v":1,"id":1,"op":"reset","args":{}}x`, CodeBadJSON, 0},
		{`{"v":1,"id":1,"op":"reset","args":{}`, CodeBadJSON, 0},
		{`{"v":1,"id":1,"id":2,"op":"reset","args":{}}`, CodeBadJSON, 0},
		{`{"v":1,"id":1,"\u0069d":2,"op":"reset","args":{}}`, CodeBadJSON, 0},
		{`{"v":1,"id":1,"op":"verify","args":{"a":{"b":{"c":{}}}}}`, CodeBadJSON, 0},
		{`{"v":1,"id":1,"op":"add_inputs","args":{"paths":[[["/a"]]]}}`, CodeBadJSON, 0},
		{`{"v":1,"id":1,"op":"add_key_file","args":{"path":"/a\ud800b"}}`, CodeBadJSON, 0},
		{`{"v":1,"id":1,"op":"add_key_file","args":{"path":"/a\udc00b"}}`, CodeBadJSON, 0},
		{`{"v":1,"id":1,"op":"add_key_file","args":{"path":"/a\ud800\u0041"}}`, CodeBadJSON, 0},
		{`{"v":1,"id":1,"\ud800":1,"op":"reset","args":{}}`, CodeBadJSON, 0},
		{"{\"v\":1,\"id\":1,\"op\":\"add_key_file\",\"args\":{\"path\":\"/a\tb\"}}", CodeBadJSON, 0},
		{`{"v":1,"id":1,"op":"add_key_file","args":{"path":"/a\x"}}`, CodeBadJSON, 0},
		{`{"v":1,"id":1,"op":"add_key_file","args":{"path":"/a\u12"}}`, CodeBadJSON, 0},
		{`{"v":1,"id":01,"op":"reset","args":{}}`, CodeBadJSON, 0},
		{`{"v":1,"id":1.,"op":"reset","args":{}}`, CodeBadJSON, 0},
		{`{"v":1,"id":-,"op":"reset","args":{}}`, CodeBadJSON, 0},
		{`{"v":1,"id":1e,"op":"reset","args":{}}`, CodeBadJSON, 0},
		{`{"v":1,"id":1,"op":"reset","args":{},}`, CodeBadJSON, 0},
		{`{"v":1,"id":1,"op":"reset","args":{"a":[1,]}}`, CodeBadJSON, 0},
		{`{"v":1,"id":1,"op":"reset","args":{"a":tru}}`, CodeBadJSON, 0},
		{`{"v":1 "id":1}`, CodeBadJSON, 0},
		{`{v:1}`, CodeBadJSON, 0},
		{`{"v":1,"id":true,"op":"reset","args":{}}`, CodeBadEnvelope, 0},
		{`{"v":1,"id":1,"op":"reset","args":{"a":null}}`, CodeBadArgs, 1},
		// Envelope.
		{`{"v":1,"op":"reset","args":{}}`, CodeBadEnvelope, 0},
		{`{"v":1,"id":0,"op":"reset","args":{}}`, CodeBadEnvelope, 0},
		{`{"v":1,"id":-1,"op":"reset","args":{}}`, CodeBadEnvelope, 0},
		{`{"v":1,"id":1.0,"op":"reset","args":{}}`, CodeBadEnvelope, 0},
		{`{"v":1,"id":1e0,"op":"reset","args":{}}`, CodeBadEnvelope, 0},
		{`{"v":1,"id":"1","op":"reset","args":{}}`, CodeBadEnvelope, 0},
		{`{"v":1,"id":2147483648,"op":"reset","args":{}}`, CodeBadEnvelope, 0},
		{`{"v":1,"id":3,"ID":3,"op":"reset","args":{}}`, CodeBadEnvelope, 3},
		{`{"v":1,"id":3,"op":"reset","args":{},"extra":true}`, CodeBadEnvelope, 3},
		{`{"id":3,"op":"reset","args":{}}`, CodeBadEnvelope, 3},
		{`{"v":"1","id":3,"op":"reset","args":{}}`, CodeBadEnvelope, 3},
		{`{"v":1,"id":3,"args":{}}`, CodeBadEnvelope, 3},
		{`{"v":1,"id":3,"op":7,"args":{}}`, CodeBadEnvelope, 3},
		{`{"v":1,"id":3,"op":"reset"}`, CodeBadEnvelope, 3},
		{`{"v":1,"id":3,"op":"reset","args":null}`, CodeBadEnvelope, 3},
		{`{"v":1,"id":3,"op":"reset","args":[]}`, CodeBadEnvelope, 3},
		{`{"v":2,"id":3,"op":"reset","args":{}}`, CodeUnsupportedVersion, 3},
		{`{"v":99999999999,"id":3,"op":"reset","args":{}}`, CodeUnsupportedVersion, 3},
		{`{"v":1,"id":3,"op":"Reset","args":{}}`, CodeUnknownOp, 3},
		{`{"v":1,"id":3,"op":"eval","args":{}}`, CodeUnknownOp, 3},
		// Arguments.
		{`{"v":1,"id":4,"op":"reset","args":{"x":1}}`, CodeBadArgs, 4},
		{`{"v":1,"id":4,"op":"hello","args":{}}`, CodeBadArgs, 4},
		{`{"v":1,"id":4,"op":"hello","args":{"versions":[]}}`, CodeBadArgs, 4},
		{`{"v":1,"id":4,"op":"hello","args":{"versions":[0]}}`, CodeBadArgs, 4},
		{`{"v":1,"id":4,"op":"hello","args":{"versions":[1,2,3,4,5,6,7,8,9]}}`, CodeBadArgs, 4},
		{`{"v":1,"id":4,"op":"hello","args":{"Versions":[1]}}`, CodeBadArgs, 4},
		{`{"v":1,"id":4,"op":"add_inputs","args":{"paths":[]}}`, CodeBadArgs, 4},
		{`{"v":1,"id":4,"op":"add_inputs","args":{"paths":[""]}}`, CodeBadArgs, 4},
		{`{"v":1,"id":4,"op":"add_inputs","args":{"paths":["` + long + `"]}}`, CodeBadArgs, 4},
		{`{"v":1,"id":4,"op":"add_inputs","args":{"paths":["/a\u0000b"]}}`, CodeBadArgs, 4},
		{`{"v":1,"id":4,"op":"add_inputs","args":{"paths":["/a\nb"]}}`, CodeBadArgs, 4},
		{`{"v":1,"id":4,"op":"add_inputs","args":{"paths":["/a\u007fb"]}}`, CodeBadArgs, 4},
		{`{"v":1,"id":4,"op":"add_inputs","args":{"paths":["/a\u0085b"]}}`, CodeBadArgs, 4},
		{`{"v":1,"id":4,"op":"add_inputs","args":{"paths":[null]}}`, CodeBadArgs, 4},
		{`{"v":1,"id":4,"op":"add_inputs","args":{"paths":"/a"}}`, CodeBadArgs, 4},
		{`{"v":1,"id":4,"op":"set_mnemonic","args":{"input":"` + strings.ToUpper(testID) + `","mnemonic":"` + b64("a") + `"}}`, CodeBadArgs, 4},
		{`{"v":1,"id":4,"op":"set_mnemonic","args":{"input":"` + testID + `"}}`, CodeBadArgs, 4},
		{`{"v":1,"id":4,"op":"set_mnemonic","args":{"input":"` + testID + `","mnemonic":""}}`, CodeBadArgs, 4},
		{`{"v":1,"id":4,"op":"set_mnemonic","args":{"input":"` + testID + `","mnemonic":"YQ"}}`, CodeBadArgs, 4},
		{`{"v":1,"id":4,"op":"set_mnemonic","args":{"input":"` + testID + `","mnemonic":"YQ==\n"}}`, CodeBadArgs, 4},
		{`{"v":1,"id":4,"op":"set_mnemonic","args":{"input":"` + testID + `","mnemonic":"YQ\u003d\u003d"}}`, CodeBadArgs, 4},
		{`{"v":1,"id":4,"op":"set_mnemonic","args":{"input":"` + testID + `","mnemonic":"` + b64(strings.Repeat("a", MaxMnemonicBytes+1)) + `"}}`, CodeBadArgs, 4},
		{`{"v":1,"id":4,"op":"set_mnemonic","args":{"input":"` + testID + `","mnemonic":["a"]}}`, CodeBadArgs, 4},
		{`{"v":1,"id":4,"op":"set_mnemonic","args":{"input":"` + testID + `","mnemonic":"/w=="}}`, CodeBadArgs, 4},
		{`{"v":1,"id":4,"op":"export","args":{"handle":"` + testID + `","format":"keystore_v3","path":"/w","password":"wMA="}}`, CodeBadArgs, 4},
		{`{"v":1,"id":4,"op":"recover","args":{}}`, CodeBadArgs, 4},
		{`{"v":1,"id":4,"op":"recover","args":{"vault":""}}`, CodeBadArgs, 4},
		{`{"v":1,"id":4,"op":"recover","args":{"vault":"a\tb"}}`, CodeBadArgs, 4},
		{`{"v":1,"id":4,"op":"recover","args":{"vault":"é"}}`, CodeBadArgs, 4},
		{`{"v":1,"id":4,"op":"recover","args":{"vault":"v","threshold":0}}`, CodeBadArgs, 4},
		{`{"v":1,"id":4,"op":"recover","args":{"vault":"v","threshold":1001}}`, CodeBadArgs, 4},
		{`{"v":1,"id":4,"op":"recover","args":{"vault":"v","requestId":""}}`, CodeBadArgs, 4},
		{`{"v":1,"id":4,"op":"recover","args":{"vault":"v","requestId":null}}`, CodeBadArgs, 4},
		{`{"v":1,"id":4,"op":"reveal","args":{"handle":"` + testID + `","format":"pem"}}`, CodeBadArgs, 4},
		{`{"v":1,"id":4,"op":"reveal","args":{"handle":"` + testID + `"}}`, CodeBadArgs, 4},
		{`{"v":1,"id":4,"op":"reveal","args":{"handle":"abc","format":"hex"}}`, CodeBadArgs, 4},
		{`{"v":1,"id":4,"op":"export","args":{"handle":"` + testID + `","format":"hex","path":"/w","password":"` + b64("p") + `"}}`, CodeBadArgs, 4},
		{`{"v":1,"id":4,"op":"export","args":{"handle":"` + testID + `","format":"keystore_v3","path":"/w"}}`, CodeBadArgs, 4},
		{`{"v":1,"id":4,"op":"cancel","args":{"request":0}}`, CodeBadArgs, 4},
		{`{"v":1,"id":4,"op":"cancel","args":{}}`, CodeBadArgs, 4},
	}
	for _, c := range cases {
		req, id, err := DecodeRequest([]byte(c.body))
		if err == nil {
			t.Errorf("%.120s: accepted as %#v", c.body, req)
			continue
		}
		if err.Code != c.code || !err.Fatal || id != c.wantID {
			t.Errorf("%.120s: got %s (fatal %v, id %d), want %s (id %d)", c.body, err, err.Fatal, id, c.code, c.wantID)
		}
	}
}

func TestDecodeRequestSecretsAreFreshSlices(t *testing.T) {
	body := []byte(`{"v":1,"id":3,"op":"set_mnemonic","args":{"input":"` + testID + `","mnemonic":"` + b64("legal winner thank") + `"}}`)
	req, _, err := DecodeRequest(body)
	if err != nil {
		t.Fatal(err)
	}
	clear(body)
	if got := string(req.Args.(*SetMnemonicArgs).Mnemonic); got != "legal winner thank" {
		t.Fatalf("mnemonic changed when the body was cleared: %q", got)
	}
	req.Clear()
	for _, c := range req.Args.(*SetMnemonicArgs).Mnemonic {
		if c != 0 {
			t.Fatal("Clear left the mnemonic in place")
		}
	}
}

func TestEncodeSecret(t *testing.T) {
	b, err := EncodeSecret(42, []byte("cU1nS3Cr3t"))
	if err != nil {
		t.Fatal(err)
	}
	var got struct {
		V      int    `json:"v"`
		ID     uint32 `json:"id"`
		OK     bool   `json:"ok"`
		Result struct {
			Secret string `json:"secret"`
		} `json:"result"`
	}
	if err := json.Unmarshal(b, &got); err != nil {
		t.Fatal(err)
	}
	if got.V != Version || got.ID != 42 || !got.OK || got.Result.Secret != "cU1nS3Cr3t" {
		t.Fatalf("got %+v", got)
	}
	for _, bad := range []string{`a"b`, `a\b`, "a\nb", "é"} {
		if _, err := EncodeSecret(1, []byte(bad)); err == nil {
			t.Errorf("%q: accepted", bad)
		}
	}
}

func TestEncodeError(t *testing.T) {
	b := EncodeError(5, OpError(CodeWrongMnemonic, "the phrase does not decrypt %s", "a.json"), []Warning{{Code: "w", Message: "m"}})
	want := `{"v":1,"id":5,"ok":false,"error":{"code":"wrong_mnemonic","message":"the phrase does not decrypt a.json"},"warnings":[{"code":"w","message":"m"}]}`
	if string(b) != want {
		t.Fatalf("got  %s\nwant %s", b, want)
	}
}

func TestCapTextInvalidUTF8(t *testing.T) {
	for _, in := range []string{strings.Repeat("\xff", 4096), strings.Repeat("\x80", 5000)} {
		b := EncodeError(1, OpError(CodeInternal, "%s", in), nil)
		var got struct{ Error struct{ Message string } }
		if err := json.Unmarshal(b, &got); err != nil {
			t.Fatal(err)
		}
		if len(got.Error.Message) > MaxMessageBytes || !utf8.ValidString(got.Error.Message) || got.Error.Message == "" {
			t.Fatalf("message of %d bytes", len(got.Error.Message))
		}
	}
}
