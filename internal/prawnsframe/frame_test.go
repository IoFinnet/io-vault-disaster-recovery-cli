// Copyright © 2026 io finnet group, inc
//
// This file is part of io finnet's tss-lib. The full copyright notice, including
// terms governing use, modification, and redistribution, is contained in the
// file LICENSE at the root of the source code distribution tree.

package prawnsframe_test

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"math/big"
	"os"
	"strings"
	"testing"

	"github.com/IoFinnet/io-vault-disaster-recovery-cli/internal/prawnsframe"
	"github.com/stretchr/testify/require"
)

// The two public upstream cases, reproduced independently with cast from-rlp /
// to-rlp / keccak in the T05d plan: the complete signing preimage bytes and M.
const (
	preimageNonce0 = "06f8e98429d103d8c08094b2a6fc338f039c2f907e7182040df07034d9daccf8b4f867808094e7f1725e7734ce288f8367e1bb143e90bb3f0512c8830138808306ddd080b844183815c8f75864089ebae96ca35f44c6faa86ff0765cf7b9ec1e62d404773ccac919f5670000000000000000000000000000000000000000000000000000000000000000df010394b2a6fc338f039c2f907e7182040df07034d9daccc5830186a0808080ea02809496209e88317341738d22442684821744ec495babc8830186a0830186a0880de0b6b3a764000080c7c6808080821e3ccd87b1a2bc2ec50000843b9aca00c0"
	preimageNonce1 = "06f8808429d103d8c00194b2a6fc338f039c2f907e7182040df07034d9daccf84bdf010394b2a6fc338f039c2f907e7182040df07034d9daccc5830186a0808080ea02809496209e88317341738d22442684821744ec495babc8830186a0830186a08803782dace9d9000080c7c6808080821e3ccd87b1a2bc2ec50000843b9aca00c0"
	digestNonce0   = "74870ffd2534babadaca5dff1022a63469adc4abbc79898fb206352f2e5af96a"
	digestNonce1   = "c3dd6d8bb4671dac1c8a4d666e3ad20c484d3a4ecad75d0dae8730afc5392ea4"
	digestNonce2   = "ca4a122da35994749c50fd69a56a870a53d90c874553958ec1f4da122d06c5c6"
)

type fixture struct {
	PublicKey string `json:"publicKey"`
	Config    struct {
		ChainID        uint64 `json:"chainId"`
		Factory        string `json:"factory"`
		Implementation string `json:"implementation"`
	} `json:"config"`
	Account        string `json:"account"`
	AccountCode    string `json:"accountCode"`
	Recipient      string `json:"recipient"`
	MaxFeeWei      string `json:"maxFeeWei"`
	PriorityFeeWei string `json:"priorityFeeWei"`
	CallGas        string `json:"callGas"`
	Transactions   []struct {
		Nonce    uint64 `json:"nonce"`
		Deployed bool   `json:"deployed"`
		ValueWei string `json:"valueWei"`
		Digest   string `json:"digest"`
		Raw      string `json:"raw"`
		Hash     string `json:"hash"`
	} `json:"transactions"`
}

func unhex(t testing.TB, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(strings.TrimPrefix(s, "0x"))
	require.NoError(t, err)
	return b
}
func addr(t testing.TB, s string) (a prawnsframe.Address) {
	t.Helper()
	copy(a[:], unhex(t, s))
	return
}
func dec(t testing.TB, s string) *big.Int {
	t.Helper()
	v, ok := new(big.Int).SetString(s, 10)
	require.True(t, ok)
	return v
}

func load(t testing.TB) (fixture, prawnsframe.Transaction) {
	t.Helper()
	b, err := os.ReadFile("testdata/native-lean-sphincs.json")
	require.NoError(t, err)
	var f fixture
	require.NoError(t, json.Unmarshal(b, &f))
	tx := prawnsframe.Transaction{
		Config:      prawnsframe.Config{ChainID: f.Config.ChainID, Factory: addr(t, f.Config.Factory), Implementation: addr(t, f.Config.Implementation)},
		MaxFee:      dec(t, f.MaxFeeWei),
		PriorityFee: dec(t, f.PriorityFeeWei),
	}
	copy(tx.PublicKey[:], unhex(t, f.PublicKey))
	return f, tx
}

func (f fixture) call(t testing.TB, n int) prawnsframe.Call {
	t.Helper()
	return prawnsframe.Call{To: addr(t, f.Recipient), Value: dec(t, f.Transactions[n].ValueWei), Gas: dec(t, f.CallGas).Uint64()}
}

// signatureOf extracts the witness signature from the upstream raw transaction.
func signatureOf(t testing.TB, raw []byte) []byte {
	t.Helper()
	require.Equal(t, byte(prawnsframe.TxType), raw[0])
	payload, err := prawnsframe.Decode(raw[1:])
	require.NoError(t, err)
	return payload.List[5].List[0].List[3].Bytes
}

func TestUpstreamCases(t *testing.T) {
	f, base := load(t)
	for n, want := range []struct{ preimage, digest string }{{preimageNonce0, digestNonce0}, {preimageNonce1, digestNonce1}} {
		tx := base
		tx.Nonce, tx.Deployed = f.Transactions[n].Nonce, f.Transactions[n].Deployed
		tx.Calls = []prawnsframe.Call{f.call(t, n)}
		p, err := prawnsframe.Prepare(tx)
		require.NoError(t, err)
		require.Equal(t, addr(t, f.Account), p.Sender)
		require.Equal(t, unhex(t, want.preimage), p.Preimage, "preimage bytes of nonce %d", n)
		require.Equal(t, unhex(t, want.digest), p.Digest[:])
		require.Equal(t, unhex(t, f.Transactions[n].Digest), p.Digest[:])
		// The unsigned envelope has the signed envelope's size: only the placeholder differs.
		raw := unhex(t, f.Transactions[n].Raw)
		require.Len(t, p.Unsigned, len(raw))
		require.Equal(t, p.Preimage, prawnsframe.SigningPreimage(decodeEnvelope(t, p.Unsigned)))
		// Attaching the upstream signature reproduces the captured raw transaction and hash.
		sig := signatureOf(t, raw)
		require.Len(t, sig, prawnsframe.SignatureSize)
		s, err := prawnsframe.Attach(p, sig)
		require.NoError(t, err)
		require.Equal(t, raw, s.Raw)
		require.Equal(t, unhex(t, f.Transactions[n].Hash), s.Hash[:])
		validated, validatedSignature, err := prawnsframe.ValidateEnvelope(p, raw)
		require.NoError(t, err)
		require.Equal(t, s, validated)
		require.Equal(t, sig, validatedSignature)
		clear(validatedSignature)
		changed := bytes.Clone(raw)
		changed[len(changed)-1] ^= 1
		_, _, err = prawnsframe.ValidateEnvelope(p, changed)
		require.Error(t, err)
		// A different same-length signature keeps M and changes the raw hash.
		other := bytes.Clone(sig)
		other[100] ^= 1
		s2, err := prawnsframe.Attach(p, other)
		require.NoError(t, err)
		require.NotEqual(t, s.Hash, s2.Hash)
		require.Equal(t, p.Digest, prawnsframe.Keccak256(prawnsframe.SigningPreimage(decodeEnvelope(t, s2.Raw))))
		// The wrong length and a missing preparation are refused.
		_, err = prawnsframe.Attach(p, sig[:prawnsframe.SignatureSize-1])
		require.ErrorIs(t, err, prawnsframe.ErrSignature)
		_, err = prawnsframe.Attach(nil, sig)
		require.ErrorIs(t, err, prawnsframe.ErrInput)
	}
	// Nonce changed to 2 with every other field of the first case held.
	tx := base
	tx.Nonce, tx.Deployed, tx.Calls = 2, false, []prawnsframe.Call{f.call(t, 0)}
	p, err := prawnsframe.Prepare(tx)
	require.NoError(t, err)
	require.Equal(t, unhex(t, digestNonce2), p.Digest[:])
	first := unhex(t, preimageNonce0)
	require.NotEqual(t, first, p.Preimage)
	require.Equal(t, len(first), len(p.Preimage))
	// The clone runtime matches the deployed account code.
	require.Equal(t, unhex(t, f.AccountCode), prawnsframe.AccountRuntime(tx.Config.Implementation, tx.PublicKey))
}

func decodeEnvelope(t testing.TB, raw []byte) prawnsframe.Item {
	t.Helper()
	it, err := prawnsframe.Decode(raw[1:])
	require.NoError(t, err)
	return it
}

func TestAtomicCalls(t *testing.T) {
	input, err := os.ReadFile("testdata/atomic-calls.json")
	require.NoError(t, err)
	tx, err := prawnsframe.ParseInput(input)
	require.NoError(t, err)
	require.True(t, tx.AtomicCalls)

	// Independent cast vectors derived from the wallet's nonce-0 preimage
	// with the two additional calls in atomic-calls.json, in order.
	for _, tc := range []struct {
		name   string
		atomic bool
		flags  []byte
		digest string
	}{
		{"atomic", true, []byte{0, 3, 4, 4, 0}, "2fb7372c006c95d689a09d5944ac16bca4450d561c9f65590b2cdea6ec883be8"},
		{"independent", false, []byte{0, 3, 0, 0, 0}, "4a0d67d789df11ec035bf5bc11a9d559cbf1411ac41a3225827421090ca605e5"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tx := tx
			tx.AtomicCalls = tc.atomic
			p, err := prawnsframe.Prepare(tx)
			require.NoError(t, err)
			require.Equal(t, unhex(t, tc.digest), p.Digest[:])
			signed, err := prawnsframe.Attach(p, bytes.Repeat([]byte{1}, prawnsframe.SignatureSize))
			require.NoError(t, err)
			for _, envelope := range [][]byte{p.Preimage, p.Unsigned, signed.Raw} {
				frames := decodeEnvelope(t, envelope).List[4].List
				require.Len(t, frames, len(tc.flags))
				for i, flag := range tc.flags {
					require.True(t, bytes.Equal(prawnsframe.QuantityU64(uint64(flag)).Bytes, frames[i].List[1].Bytes), "frame %d flags", i)
				}
			}
		})
	}

	// A single SENDER frame terminates its own group. Its existing wallet
	// encoding remains exact with or without a deployment prefix.
	f, base := load(t)
	for i, v := range f.Transactions {
		base.Nonce, base.Deployed, base.AtomicCalls = v.Nonce, v.Deployed, true
		base.Calls = []prawnsframe.Call{f.call(t, i)}
		p, err := prawnsframe.Prepare(base)
		require.NoError(t, err)
		require.Equal(t, unhex(t, v.Digest), p.Digest[:])
	}
}

func TestWitnessProjection(t *testing.T) {
	f, base := load(t)
	base.Nonce, base.Deployed, base.Calls = 1, true, []prawnsframe.Call{f.call(t, 1)}
	p, err := prawnsframe.Prepare(base)
	require.NoError(t, err)
	payload := decodeEnvelope(t, p.Unsigned)
	// A witness with an explicit msg keeps its signature bytes in the preimage.
	sig := bytes.Repeat([]byte{7}, prawnsframe.SignatureSize)
	explicit := prawnsframe.List(prawnsframe.Str(nil), prawnsframe.Str(nil), prawnsframe.Str([]byte("explicit message")), prawnsframe.Str(sig))
	payload.List[5] = prawnsframe.List(explicit)
	withBytes := prawnsframe.SigningPreimage(payload)
	require.Contains(t, string(withBytes), string(sig))
	sig2 := bytes.Repeat([]byte{8}, prawnsframe.SignatureSize)
	payload.List[5].List[0].List[3] = prawnsframe.Str(sig2)
	require.NotEqual(t, prawnsframe.Keccak256(withBytes), prawnsframe.Keccak256(prawnsframe.SigningPreimage(payload)))
	// A list-valued message in a caller-built Item is distinct from an empty byte string.
	witness := prawnsframe.Item{List: []prawnsframe.Item{prawnsframe.Str(nil), prawnsframe.Str(nil), {List: []prawnsframe.Item{}}, prawnsframe.Str(sig)}}
	payload.List[5] = prawnsframe.Item{List: []prawnsframe.Item{witness}}
	require.Equal(t, prawnsframe.Envelope(payload), prawnsframe.SigningPreimage(payload))
	// A mixed envelope elides only the empty-msg witness.
	explicit = prawnsframe.List(prawnsframe.Str(nil), prawnsframe.Str(nil), prawnsframe.Str([]byte("explicit message")), prawnsframe.Str(sig))
	empty := prawnsframe.List(prawnsframe.Str(nil), prawnsframe.Str(nil), prawnsframe.Str(nil), prawnsframe.Str(sig))
	payload.List[5] = prawnsframe.List(explicit, empty)
	mixed := decodeEnvelope(t, prawnsframe.SigningPreimage(payload))
	require.Equal(t, sig, mixed.List[5].List[0].List[3].Bytes)
	require.Equal(t, []byte{0x1e, 0x3c}, mixed.List[5].List[1].List[3].Bytes)
	// Other witness metadata is preserved.
	require.Equal(t, []byte("explicit message"), mixed.List[5].List[0].List[2].Bytes)
}

func TestRLP(t *testing.T) {
	for _, tc := range []struct {
		item prawnsframe.Item
		want string
	}{
		{prawnsframe.Str(nil), "80"},
		{prawnsframe.Str([]byte{0}), "00"},
		{prawnsframe.Str([]byte{0x7f}), "7f"},
		{prawnsframe.Str([]byte{0x80}), "8180"},
		{prawnsframe.Str(bytes.Repeat([]byte{1}, 55)), "b7" + strings.Repeat("01", 55)},
		{prawnsframe.Str(bytes.Repeat([]byte{1}, 56)), "b838" + strings.Repeat("01", 56)},
		{prawnsframe.List(), "c0"},
		{prawnsframe.Item{List: []prawnsframe.Item{}}, "c0"},
		{prawnsframe.Item{List: []prawnsframe.Item{prawnsframe.Str([]byte{1})}}, "c101"},
		{prawnsframe.List(prawnsframe.Str(bytes.Repeat([]byte{1}, 55))), "f838b7" + strings.Repeat("01", 55)},
		{prawnsframe.List(prawnsframe.Str(nil), prawnsframe.List()), "c280c0"},
		{prawnsframe.QuantityU64(0), "80"},
		{prawnsframe.QuantityU64(7740), "821e3c"},
		{prawnsframe.QuantityU64(701563864), "8429d103d8"},
	} {
		enc := prawnsframe.Encode(tc.item)
		require.Equal(t, tc.want, hex.EncodeToString(enc))
		back, err := prawnsframe.Decode(enc)
		require.NoError(t, err)
		require.Equal(t, enc, prawnsframe.Encode(back))
	}
	for _, bad := range []string{"", "8100", "b800", "b83701", "c1", "8180ff", "b90000", "b838", "f838", "b90800", "f90800"} {
		_, err := prawnsframe.Decode(unhex(t, bad))
		require.Error(t, err, bad)
	}
}

func TestInputValidation(t *testing.T) {
	good := `{"chainId":"701563864","factory":"0xe7f1725E7734CE288F8367e1Bb143E90bb3F0512","implementation":"0xCafac3dD18aC6c6e92c921884f9E4176737C052c","publicKey":"0xf75864089ebae96ca35f44c6faa86ff0765cf7b9ec1e62d404773ccac919f567","nonce":"0","deployed":false,"maxFeePerGas":"50000000000000000","maxPriorityFeePerGas":"0x3b9aca00","calls":[{"to":"0x96209e88317341738d22442684821744ec495bab","value":"1000000000000000000","data":"0x","gas":"100000"}]}`
	tx, err := prawnsframe.ParseInput([]byte(good))
	require.NoError(t, err)
	p, err := prawnsframe.Prepare(tx)
	require.NoError(t, err)
	require.Equal(t, unhex(t, digestNonce0), p.Digest[:])
	for name, mutate := range map[string]func(string) string{
		"unknown field":    func(s string) string { return strings.Replace(s, `"nonce"`, `"extra":1,"nonce"`, 1) },
		"numeric quantity": func(s string) string { return strings.Replace(s, `"nonce":"0"`, `"nonce":0`, 1) },
		"leading zero":     func(s string) string { return strings.Replace(s, `"nonce":"0"`, `"nonce":"01"`, 1) },
		"nonminimal hex":   func(s string) string { return strings.Replace(s, `"0x3b9aca00"`, `"0x03b9aca00"`, 1) },
		"hex plus":         func(s string) string { return strings.Replace(s, `"nonce":"0"`, `"nonce":"0x+01"`, 1) },
		"hex minus zero":   func(s string) string { return strings.Replace(s, `"nonce":"0"`, `"nonce":"0x-0"`, 1) },
		"trailing bracket": func(s string) string { return s + "]" },
		"trailing brace":   func(s string) string { return s + "}" },
		"negative":         func(s string) string { return strings.Replace(s, `"nonce":"0"`, `"nonce":"-1"`, 1) },
		"short address": func(s string) string {
			return strings.Replace(s, `0x96209e88317341738d22442684821744ec495bab`, `0x96209e88`, 1)
		},
		"odd hex": func(s string) string { return strings.Replace(s, `"data":"0x"`, `"data":"0x0"`, 1) },
		"short key": func(s string) string {
			return strings.Replace(s, `f75864089ebae96ca35f44c6faa86ff0765cf7b9ec1e62d404773ccac919f567`, `f758`, 1)
		},
		"nonce overflow": func(s string) string { return strings.Replace(s, `"nonce":"0"`, `"nonce":"18446744073709551616"`, 1) },
		"trailing data":  func(s string) string { return s + "{}" },
		"missing value":  func(s string) string { return strings.Replace(s, `"value":"1000000000000000000",`, ``, 1) },
	} {
		_, err := prawnsframe.ParseInput([]byte(mutate(good)))
		require.ErrorIs(t, err, prawnsframe.ErrInput, name)
	}
	for _, valid := range []string{"0x0", "0x1", "0xaF", "0xFf"} {
		input := strings.Replace(good, `"nonce":"0"`, `"nonce":"`+valid+`"`, 1)
		_, err := prawnsframe.ParseInput([]byte(input + "\n\t"))
		require.NoError(t, err, valid)
	}
	overflow := new(big.Int).Lsh(big.NewInt(1), 256)
	maximum := new(big.Int).Sub(overflow, big.NewInt(1))
	top := tx
	top.MaxFee, top.PriorityFee = maximum, maximum
	top.Calls = []prawnsframe.Call{tx.Calls[0]}
	top.Calls[0].Value = maximum
	_, err = prawnsframe.Prepare(top)
	require.NoError(t, err)
	for name, mutate := range map[string]func(*prawnsframe.Transaction){
		"max fee too wide":      func(x *prawnsframe.Transaction) { x.MaxFee = overflow },
		"priority fee too wide": func(x *prawnsframe.Transaction) { x.PriorityFee = overflow },
		"call value too wide":   func(x *prawnsframe.Transaction) { x.Calls[0].Value = overflow },
		"zero max fee":          func(x *prawnsframe.Transaction) { x.MaxFee = big.NewInt(0) },
		"no calls":              func(x *prawnsframe.Transaction) { x.Calls = nil },
		"low call gas":          func(x *prawnsframe.Transaction) { x.Calls[0].Gas = 20999 },
		"high call gas":         func(x *prawnsframe.Transaction) { x.Calls[0].Gas = 5000001 },
		"long calldata":         func(x *prawnsframe.Transaction) { x.Calls[0].Data = make([]byte, 4097) },
		"zero chain":            func(x *prawnsframe.Transaction) { x.Config.ChainID = 0 },
		"nil value":             func(x *prawnsframe.Transaction) { x.Calls[0].Value = nil },
	} {
		x := tx
		x.Calls = []prawnsframe.Call{tx.Calls[0]}
		mutate(&x)
		_, err := prawnsframe.Prepare(x)
		require.ErrorIs(t, err, prawnsframe.ErrInput, name)
	}
	// Independent call frames keep their order.
	tx.Calls = append(tx.Calls, prawnsframe.Call{To: tx.Calls[0].To, Value: big.NewInt(1), Gas: 21000, Data: []byte{1, 2}})
	p, err = prawnsframe.Prepare(tx)
	require.NoError(t, err)
	payload := decodeEnvelope(t, p.Preimage)
	frames := payload.List[4].List
	require.Len(t, frames, 4)
	require.Equal(t, []byte{1, 2}, frames[3].List[5].Bytes)
	require.Equal(t, []byte{1}, frames[3].List[4].Bytes)
}
