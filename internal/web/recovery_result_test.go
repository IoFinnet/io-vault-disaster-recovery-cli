// Copyright (C) 2021 io finnet group, inc.
// SPDX-License-Identifier: AGPL-3.0-or-later
// Full license text available in LICENSE file in repository root.

package web

import (
	"bytes"
	"encoding/json"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Public test fixtures (see test-files/README.md): three shares of one vault and their mnemonics.
var recoveryFixtures = []struct{ file, mnemonic string }{
	{"new_bvn.json", "domain damp hill depth label eye erode dutch impulse betray floor donate bonus hover bitter ring unfold poet identify capital combine question profit april"},
	{"new_x2q.json", "found midnight praise exhibit weather neutral inmate strong grass famous blind pet frozen shock avocado ring fringe planet opera license stand coil beauty capable"},
	{"new_u44.json", "aerobic foam smooth immune card tragic window myth planet notice piece agree add target tortoise weather kite track spot dish dignity twice gadget spell"},
}

const recoveryFixtureVaultID = "yz5x2a7zhwwt7r0lv4gklqns"

// The recovery result the browser UI renders carries the EdDSA key, public key and the SOL and
// XRP addresses, and nothing for Bittensor or for chain tool commands.
func TestHandleRecovery_ResultJSON(t *testing.T) {
	var body bytes.Buffer
	form := multipart.NewWriter(&body)
	for _, f := range recoveryFixtures {
		data, err := os.ReadFile(filepath.Join("..", "..", "test-files", f.file))
		require.NoError(t, err)
		part, err := form.CreateFormFile("files", f.file)
		require.NoError(t, err)
		_, err = part.Write(data)
		require.NoError(t, err)
		require.NoError(t, form.WriteField("mnemonics", f.mnemonic))
	}
	require.NoError(t, form.WriteField("vaultId", recoveryFixtureVaultID))
	require.NoError(t, form.Close())

	s := &Server{tempDir: t.TempDir(), exportDir: t.TempDir(), zipExtractedDirs: map[string]struct{}{}}
	// /api/recover refuses on a connected computer, and test machines usually are: report offline.
	s.checkNetwork = func() NetworkStatus { return NetworkStatus{Adapters: []NetworkAdapter{}} }
	req := httptest.NewRequest(http.MethodPost, "/api/recover", &body)
	req.Header.Set("Content-Type", form.FormDataContentType())
	rec := httptest.NewRecorder()
	s.handleRecovery(rec, req)

	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	raw, err := io.ReadAll(rec.Body)
	require.NoError(t, err)

	var result map[string]any
	require.NoError(t, json.Unmarshal(raw, &result))
	require.Equal(t, true, result["success"], string(raw))

	for _, field := range []string{"address", "ecdsaPrivateKey", "eddsaPrivateKey", "eddsaPublicKey", "xrplAddress", "solanaAddress"} {
		assert.NotEmpty(t, result[field], field)
	}
	assert.Regexp(t, `^[0-9a-f]{64}$`, result["eddsaPrivateKey"])
	assert.NotContains(t, result, "bittensorAddress")
	for _, forbidden := range []string{"bittensor", "ss58", "npm start", "--private-key"} {
		assert.NotContains(t, string(bytes.ToLower(raw)), forbidden)
	}
}
