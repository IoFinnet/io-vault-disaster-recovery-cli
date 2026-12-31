// Copyright (C) 2021 io finnet group, inc.
// SPDX-License-Identifier: AGPL-3.0-or-later
// Full license text available in LICENSE file in repository root.

package dr

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// fixtureSecret stands in for a share value. A test fails if it shows up in an error.
const fixtureSecret = "73120568390148726390187263901872639018726390187263901872639018726390"

// malformedSharePayloads are share payloads that fail to decode, each with fixtureSecret at the
// spot the decoder complains about.
var malformedSharePayloads = map[string]string{
	"xi not a number":  `{"Data":[{"Xi":"` + fixtureSecret + `z","ShareID":2}],"VaultId":"vault-1","Threshold":2}`,
	"xi quoted number": `{"Data":[{"Xi":"0x` + fixtureSecret + `","ShareID":2}],"VaultId":"vault-1","Threshold":2}`,
	"number for text":  `{"Data":[{"Xi":1,"ShareID":2}],"VaultId":` + fixtureSecret + `,"Threshold":2}`,
	"syntax error":     `{"Data":[{"Xi":` + fixtureSecret + `q,"ShareID":2}],"VaultId":"vault-1","Threshold":2}`,
}

// The decoder's own messages do quote the input; this is what DecodeError keeps out.
func TestDecodeError_LibraryErrorsQuoteTheSecret(t *testing.T) {
	var s ECDSASharesAndVaultId
	for _, name := range []string{"xi not a number", "xi quoted number"} {
		err := json.Unmarshal([]byte(malformedSharePayloads[name]), &s)
		require.Error(t, err)
		require.Contains(t, err.Error(), fixtureSecret, "%s: the library no longer quotes the value", name)
	}
}

func TestDecodeError_KeepsOnlyOffsetOrField(t *testing.T) {
	var s ECDSASharesAndVaultId
	err := json.Unmarshal([]byte(malformedSharePayloads["syntax error"]), &s)
	require.EqualError(t, DecodeError("bad", err),
		fmt.Sprintf("bad: malformed JSON at byte offset %d", strings.Index(malformedSharePayloads["syntax error"], "q")+1))

	// A type error is reported at the end of the offending value.
	numberForText := malformedSharePayloads["number for text"]
	err = json.Unmarshal([]byte(numberForText), &s)
	require.EqualError(t, DecodeError("bad", err), fmt.Sprintf("bad: field VaultId has the wrong type at byte offset %d",
		strings.Index(numberForText, fixtureSecret)+len(fixtureSecret)))

	err = json.Unmarshal([]byte(`"`+fixtureSecret+`"`), new(int))
	require.EqualError(t, DecodeError("bad", err), fmt.Sprintf("bad: a value has the wrong type at byte offset %d", len(fixtureSecret)+2))

	err = json.Unmarshal([]byte(malformedSharePayloads["xi not a number"]), &s)
	require.EqualError(t, DecodeError("bad", err), "bad: a value could not be decoded")
}

func TestDecryptAndParse_ErrorDoesNotQuoteShare(t *testing.T) {
	for name, payload := range malformedSharePayloads {
		for algo, label := range map[string]string{"ECDSA": "ECDSA", "EDDSA": "EdDSA"} {
			t.Run(name+"/"+algo, func(t *testing.T) {
				privPEM, file := envelopeForTest(t, []byte(payload), algo, nil)
				_, err := DecryptAndParse(privPEM, file)
				require.Error(t, err)
				require.Contains(t, err.Error(), "invalid "+label+" .dr payload")
				require.NotContains(t, err.Error(), fixtureSecret)
			})
		}
	}
}

func TestParseMobileSharePayload_ErrorDoesNotQuoteShare(t *testing.T) {
	for name, share := range malformedSharePayloads {
		for _, algo := range []string{"ECDSA", "EDDSA"} {
			t.Run(name+"/"+algo, func(t *testing.T) {
				shares := []MobileShare{{Algorithm: algo, Curve: "x", Data: base64.StdEncoding.EncodeToString([]byte(share))}}
				v5, err := json.Marshal(MobileSharePayload{Threshold: 2, Shares: shares})
				require.NoError(t, err)
				v4, err := json.Marshal(shares)
				require.NoError(t, err)
				for _, payload := range [][]byte{v5, v4} {
					_, err := ParseMobileSharePayload(payload)
					require.Error(t, err)
					require.NotContains(t, err.Error(), fixtureSecret)
				}
			})
		}
	}

	// The outer payload carries the shares as base64 text; a broken outer payload must not be
	// quoted either.
	for _, payload := range []string{
		`{"threshold":2,"shares":[{"algorithm":"ECDSA","curve":"x","data":` + fixtureSecret + `}]}`,
		`[{"algorithm":"ECDSA","curve":"x","data":` + fixtureSecret + `}]`,
		`{"threshold":2,"shares":[{"algorithm":"ECDSA","curve":"x","data":"` + fixtureSecret + `"` + fixtureSecret + `}]}`,
	} {
		_, err := ParseMobileSharePayload([]byte(payload))
		require.Error(t, err)
		require.NotContains(t, err.Error(), fixtureSecret)
	}
}
