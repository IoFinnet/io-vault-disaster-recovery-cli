// Copyright (C) 2021 io finnet group, inc.
// SPDX-License-Identifier: AGPL-3.0-or-later
// Full license text available in LICENSE file in repository root.

package main

import (
	"bytes"
	"encoding/base64"
	"fmt"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
)

// Bridge is the only type bound to JavaScript. Spike only: it tunnels the existing multipart API
// over the Wails bridge, because Wails v2 cannot carry multipart request bodies through its asset
// server on Linux (crash) or macOS (empty body), wailsapp/wails#6068. The real app replaces this with
// typed methods and Go-side native file dialogs (BONY-3615, BONY-3618).
type Bridge struct {
	api http.Handler
}

// BridgeFile is one file the UI hands over, base64 encoded.
type BridgeFile struct {
	Field string `json:"field"`
	Name  string `json:"name"`
	Data  string `json:"data"`
}

// BridgeResponse is the HTTP status and JSON body of the tunnelled API call.
type BridgeResponse struct {
	Status int    `json:"status"`
	Body   string `json:"body"`
}

var bridgePaths = map[string]bool{
	"/api/verify": true, "/api/recover": true, "/api/list-vaults": true,
	"/api/list-zip-files": true, "/api/network-status": true,
}

// Call runs one allow-listed API endpoint in-process.
func (b *Bridge) Call(path string, files []BridgeFile, fields map[string]string) (BridgeResponse, error) {
	if !bridgePaths[path] {
		return BridgeResponse{}, fmt.Errorf("path not allowed: %q", path)
	}
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	for k, v := range fields {
		if err := mw.WriteField(k, v); err != nil {
			return BridgeResponse{}, err
		}
	}
	for _, f := range files {
		data, err := base64.StdEncoding.DecodeString(f.Data)
		if err != nil {
			return BridgeResponse{}, fmt.Errorf("file %q: %w", f.Name, err)
		}
		w, err := mw.CreateFormFile(f.Field, f.Name)
		if err != nil {
			return BridgeResponse{}, err
		}
		w.Write(data)
	}
	mw.Close()
	req := httptest.NewRequest(http.MethodPost, path, &buf)
	req.Header.Set("Content-Type", mw.FormDataContentType())
	rec := httptest.NewRecorder()
	b.api.ServeHTTP(rec, req)
	return BridgeResponse{Status: rec.Code, Body: rec.Body.String()}, nil
}
