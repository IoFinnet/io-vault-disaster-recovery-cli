// Copyright (C) 2021 io finnet group, inc.
// SPDX-License-Identifier: AGPL-3.0-or-later
// Full license text available in LICENSE file in repository root.

package web

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"

	"github.com/IoFinnet/io-vault-disaster-recovery-cli/internal/wif"
)

// recoveredKeys holds the master private keys of a recovery response as text in buffers the
// server owns, so they can be cleared once the response is written. They fill the
// ecdsaPrivateKey, testnetWIF, mainnetWIF and eddsaPrivateKey fields of RecoveryResult, which the
// handler leaves empty.
type recoveredKeys struct {
	ecdsaPrivateKey, testnetWIF, mainnetWIF, eddsaPrivateKey []byte
}

// newRecoveredKeys encodes the keys as hex and WIF text. edSK may be nil.
func newRecoveredKeys(ecSK, edSK []byte) recoveredKeys {
	k := recoveredKeys{
		ecdsaPrivateKey: hex.AppendEncode(nil, ecSK),
		testnetWIF:      wif.ToBitcoinWIFBytes(ecSK, true, true),
		mainnetWIF:      wif.ToBitcoinWIFBytes(ecSK, false, true),
	}
	if edSK != nil {
		k.eddsaPrivateKey = hex.AppendEncode(nil, edSK)
	}
	return k
}

func (k *recoveredKeys) wipe() {
	wipe(k.ecdsaPrivateKey)
	wipe(k.testnetWIF)
	wipe(k.mainnetWIF)
	wipe(k.eddsaPrivateKey)
}

// errKeyFieldsSet is returned by writeRecoveryJSON when result carries key text itself, which would
// put a second copy of each key into the response.
var errKeyFieldsSet = errors.New("recovery result carries private key fields; they are written from recoveredKeys")

// errKeyText is returned by writeRecoveryJSON for key text that JSON would have to escape. Hex and
// base58 never need escaping, so this only guards against a caller passing something else.
var errKeyText = errors.New("private key text is not hex or base58")

// writeRecoveryJSON writes result as JSON, byte for byte what json.Encoder writes for it (one
// object, fields in their declared order, and a newline), with the master key fields filled from
// keys. result must not carry the master key fields itself; if it does, nothing is written and
// errKeyFieldsSet is returned.
//
// Private keys (the master keys in keys and the HD child keys in result.HDAddresses) never pass
// through encoding/json, whose pooled buffers would keep them. They are hex and base58 text,
// which JSON carries as is, so they are copied straight into one buffer sized up front and
// cleared after the write. The other fields are not secret and are encoded with encoding/json one
// value at a time. What this cannot reach: the HTTP server's own write buffers, the socket, the
// browser, and the HD child key strings inside result.
func writeRecoveryJSON(w io.Writer, result RecoveryResult, keys recoveredKeys) error {
	if result.EcdsaPrivateKey != "" || result.TestnetWIF != "" || result.MainnetWIF != "" || result.EddsaPrivateKey != "" {
		return errKeyFieldsSet
	}
	// The first pass only measures, so the buffer never grows and leaves no copies behind.
	size := &jsonWriter{counting: true}
	size.recovery(&result, &keys)
	if size.err != nil {
		return size.err
	}
	out := &jsonWriter{buf: make([]byte, 0, size.n)}
	out.recovery(&result, &keys)
	_, err := w.Write(out.buf)
	wipe(out.buf)
	if err == nil {
		err = out.err
	}
	return err
}

// jsonWriter appends JSON text to buf, or with counting set only adds up its length in n.
type jsonWriter struct {
	buf      []byte
	n        int
	counting bool
	err      error
}

func (j *jsonWriter) str(s string) {
	if j.counting {
		j.n += len(s)
		return
	}
	j.buf = append(j.buf, s...)
}

func (j *jsonWriter) bytes(b []byte) {
	if j.counting {
		j.n += len(b)
		return
	}
	j.buf = append(j.buf, b...)
}

// key writes a field name, preceded by a comma unless it is the first field of its object.
func (j *jsonWriter) key(fields *int, name string) {
	if *fields > 0 {
		j.str(",")
	}
	*fields++
	j.str(`"`)
	j.str(name)
	j.str(`":`)
}

// value writes v as encoding/json does. Only values that are not secret go through here.
func (j *jsonWriter) value(v any) {
	b, err := json.Marshal(v)
	if err != nil && j.err == nil {
		j.err = err
	}
	j.bytes(b)
}

// publicString writes a string field that is left out when empty, like omitempty.
func (j *jsonWriter) publicString(fields *int, name, v string) {
	if v == "" {
		return
	}
	j.key(fields, name)
	j.value(v)
}

// secretText writes key text as a JSON string without passing it through encoding/json. It
// refuses text that would need escaping.
func secretText[T string | []byte](j *jsonWriter, fields *int, name string, v T, omitEmpty bool) {
	if omitEmpty && len(v) == 0 {
		return
	}
	for i := 0; i < len(v); i++ {
		c := v[i]
		if !('0' <= c && c <= '9' || 'a' <= c && c <= 'z' || 'A' <= c && c <= 'Z') {
			if j.err == nil {
				j.err = errKeyText
			}
			return
		}
	}
	j.key(fields, name)
	j.str(`"`)
	if j.counting {
		j.n += len(v)
	} else {
		j.buf = append(j.buf, v...)
	}
	j.str(`"`)
}

// recovery writes r with the master keys from k, in the field order and with the omitempty rules
// of RecoveryResult. TestWriteRecoveryJSON_MatchesEncoderForEveryField fails when a field is
// added to RecoveryResult or HDAddressResult and not here.
func (j *jsonWriter) recovery(r *RecoveryResult, k *recoveredKeys) {
	fields := 0
	j.str("{")
	j.key(&fields, "success")
	j.value(r.Success)
	j.publicString(&fields, "errorMessage", r.ErrorMessage)
	j.publicString(&fields, "address", r.Address)
	secretText(j, &fields, "ecdsaPrivateKey", k.ecdsaPrivateKey, true)
	secretText(j, &fields, "testnetWIF", k.testnetWIF, true)
	secretText(j, &fields, "mainnetWIF", k.mainnetWIF, true)
	secretText(j, &fields, "eddsaPrivateKey", k.eddsaPrivateKey, true)
	j.publicString(&fields, "eddsaPublicKey", r.EddsaPublicKey)
	j.publicString(&fields, "xrplAddress", r.XRPLAddress)
	j.publicString(&fields, "solanaAddress", r.SolanaAddress)
	j.publicString(&fields, "exportedKsFile", r.ExportedKsFile)
	if len(r.HDAddresses) > 0 {
		j.key(&fields, "hdAddresses")
		j.str("[")
		for i := range r.HDAddresses {
			if i > 0 {
				j.str(",")
			}
			j.hdAddress(&r.HDAddresses[i])
		}
		j.str("]")
	}
	j.publicString(&fields, "hdError", r.HDError)
	if len(r.Warnings) > 0 {
		j.key(&fields, "warnings")
		j.value(r.Warnings)
	}
	j.str("}\n")
}

func (j *jsonWriter) hdAddress(a *HDAddressResult) {
	fields := 0
	j.str("{")
	j.key(&fields, "address")
	j.value(a.Address)
	j.key(&fields, "path")
	j.value(a.Path)
	j.key(&fields, "algorithm")
	j.value(a.Algorithm)
	j.key(&fields, "curve")
	j.value(a.Curve)
	j.key(&fields, "publicKey")
	j.value(a.PublicKey)
	secretText(j, &fields, "privateKey", a.PrivateKey, false)
	secretText(j, &fields, "wif", a.WIF, true)
	j.str("}")
}
