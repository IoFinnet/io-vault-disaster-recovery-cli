// Copyright (C) 2021 io finnet group, inc.
// SPDX-License-Identifier: AGPL-3.0-or-later
// Full license text available in LICENSE file in repository root.

//go:build spike

package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"

	"github.com/wailsapp/wails/v2/pkg/runtime"
)

// Spike only. DR_SPIKE_SELFTEST names a JSON plan of synthetic fixtures; once the page loads, the
// webview uploads them to /api/verify and /api/recover exactly as the UI does, reports the outcome
// to /spike/report and the app quits. This exercises multipart POST bodies through the in-process
// asset server inside the network jail.
const selftestEnv = "DR_SPIKE_SELFTEST"

type selftestPlan struct {
	VaultID string `json:"vaultId"`
	Files   []struct {
		Path     string `json:"path"`
		Mnemonic string `json:"mnemonic"`
	} `json:"files"`
}

type selftestFile struct {
	Name     string `json:"name"`
	Data     string `json:"data"` // base64
	Mnemonic string `json:"mnemonic"`
}

func selftestOnDomReady(ctx context.Context) {
	planPath := os.Getenv(selftestEnv)
	if planPath == "" {
		return
	}
	raw, err := os.ReadFile(planPath)
	if err != nil {
		log.Fatalf("selftest: read plan: %v", err)
	}
	var plan selftestPlan
	if err := json.Unmarshal(raw, &plan); err != nil {
		log.Fatalf("selftest: parse plan: %v", err)
	}
	files := make([]selftestFile, 0, len(plan.Files))
	for _, f := range plan.Files {
		if !filepath.IsAbs(f.Path) {
			// Relative to the plan, so a sandboxed macOS bundle can carry both in its Resources.
			f.Path = filepath.Join(filepath.Dir(planPath), f.Path)
		}
		data, err := os.ReadFile(f.Path)
		if err != nil {
			log.Fatalf("selftest: read %s: %v", f.Path, err)
		}
		files = append(files, selftestFile{filepath.Base(f.Path), base64.StdEncoding.EncodeToString(data), f.Mnemonic})
	}
	filesJSON, _ := json.Marshal(files)
	vaultJSON, _ := json.Marshal(plan.VaultID)
	log.Printf("selftest: page loaded, uploading %d files from the webview", len(files))
	runtime.WindowExecJS(ctx, fmt.Sprintf(selftestJS, filesJSON, vaultJSON))
}

// The report carries statuses and public fields only; key material is reduced to presence flags.
const selftestJS = `(async () => {
  const files = %s, vaultId = %s, report = {};
  const call = async (path, extra) => {
    const bf = files.map(f => ({field: 'files', name: f.name, data: f.data}));
    const fields = Object.assign({}, extra || {});
    for (const f of files) fields['mnemonic_' + f.name.replace(/\.[^.]+$/, '')] = f.mnemonic;
    const res = await window.go.main.Bridge.Call(path, bf, fields);
    return {status: res.status, json: JSON.parse(res.body)};
  };
  try {
    const v = await call('/api/verify');
    report.verify = {status: v.status, vaults: (v.json.vaults || []).map(x => x.vaultId || x.VaultID || Object.keys(x).join(','))};
    const r = await call('/api/recover', {vaultId});
    const rj = r.json;
    report.recover = {status: r.status, success: rj.success, error: rj.errorMessage, networkBlocked: rj.networkBlocked,
      address: rj.address, solana: rj.solanaAddress, sharesUsed: rj.sharesUsed, threshold: rj.threshold,
      ecdsaKeyInJS: !!rj.ecdsaPrivateKey, eddsaKeyInJS: !!rj.eddsaPrivateKey};
    try { await window.go.main.Bridge.Call('/etc/passwd', [], {}); report.disallowedPath = 'ALLOWED'; }
    catch (e) { report.disallowedPath = 'rejected: ' + e; }
    try { await fetch('https://example.com/', {mode: 'no-cors'}); report.externalFetch = 'SUCCEEDED'; }
    catch (e) { report.externalFetch = 'blocked: ' + e.message; }
  } catch (e) { report.error = String(e); }
  await fetch('/spike/report', {method: 'POST', body: JSON.stringify(report)});
})();`

// selftestReport logs the webview's report and quits the app.
func selftestReport(ctx *context.Context, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/spike/report" {
			next.ServeHTTP(w, r)
			return
		}
		body, _ := io.ReadAll(io.LimitReader(r.Body, 1<<20))
		log.Printf("selftest report: %s", body)
		w.WriteHeader(http.StatusNoContent)
		if *ctx != nil {
			go runtime.Quit(*ctx)
		}
	})
}
