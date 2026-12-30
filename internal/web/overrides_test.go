// Copyright (C) 2021 io finnet group, inc.
// SPDX-License-Identifier: AGPL-3.0-or-later
// Full license text available in LICENSE file in repository root.

package web

import (
	"bytes"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/require"
)

func formRequest(t *testing.T, fields map[string]string) *http.Request {
	t.Helper()
	var body bytes.Buffer
	mw := multipart.NewWriter(&body)
	for k, v := range fields {
		require.NoError(t, mw.WriteField(k, v))
	}
	require.NoError(t, mw.Close())
	req := httptest.NewRequest("POST", "/api/recover", &body)
	req.Header.Set("Content-Type", mw.FormDataContentType())
	return req
}

// BONY-1965: a malformed override used to be read as 0 and silently applied.
func TestHandleRecovery_RejectsMalformedOverrides(t *testing.T) {
	s := &Server{tempDir: t.TempDir(), exportDir: t.TempDir(), zipExtractedDirs: map[string]struct{}{}}
	for field, value := range map[string]string{
		"nonceOverride":  "abc",
		"quorumOverride": "2x",
	} {
		for _, v := range []string{value, "1.5", "0x2", "99999999999999999999"} {
			rec := httptest.NewRecorder()
			s.handleRecovery(rec, formRequest(t, map[string]string{"vaultId": "v", field: v}))
			require.Equal(t, http.StatusBadRequest, rec.Code, "%s=%q", field, v)
			require.Contains(t, rec.Body.String(), field, "%s=%q", field, v)
		}
	}

	rec := httptest.NewRecorder()
	s.handleRecovery(rec, formRequest(t, map[string]string{"vaultId": "v", "quorumOverride": "-1"}))
	require.Equal(t, http.StatusBadRequest, rec.Code)
	require.Contains(t, rec.Body.String(), "quorumOverride")
}

func TestParseOverride(t *testing.T) {
	for raw, want := range map[string]struct {
		value int
		set   bool
		err   bool
	}{
		"":    {0, false, false},
		"  ":  {0, false, false},
		"0":   {0, true, false},
		" 3 ": {3, true, false},
		"-1":  {-1, true, false},
		"abc": {0, false, true},
		"3a":  {0, false, true},
	} {
		value, set, err := parseOverride(formRequest(t, map[string]string{"nonceOverride": raw}), "nonceOverride")
		require.Equal(t, want.err, err != nil, "%q", raw)
		require.Equal(t, want.value, value, "%q", raw)
		require.Equal(t, want.set, set, "%q", raw)
	}
}
