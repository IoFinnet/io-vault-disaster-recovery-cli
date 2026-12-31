// Copyright (C) 2021 io finnet group, inc.
// SPDX-License-Identifier: AGPL-3.0-or-later
// Full license text available in LICENSE file in repository root.

package main

// Known-answer tests: every case in testdata/kat/cases.json runs through the real recovery and
// every printed field is compared exactly with testdata/kat/expected.json, whose values were
// produced by an independent implementation (testdata/kat/reference). See testdata/kat/README.md.

import (
	"bytes"
	"encoding/csv"
	"encoding/hex"
	"encoding/json"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/IoFinnet/io-vault-disaster-recovery-cli/internal/hd"
	"github.com/IoFinnet/io-vault-disaster-recovery-cli/internal/recoverypipeline"
	"github.com/IoFinnet/io-vault-disaster-recovery-cli/internal/solana"
	"github.com/IoFinnet/io-vault-disaster-recovery-cli/internal/ui"
	"github.com/IoFinnet/io-vault-disaster-recovery-cli/internal/web"
	"github.com/IoFinnet/io-vault-disaster-recovery-cli/internal/wif"
	"github.com/IoFinnet/io-vault-disaster-recovery-cli/internal/xrpl"
	"github.com/decred/dcrd/dcrec/edwards/v2"
	"github.com/ethereum/go-ethereum/accounts/keystore"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/stretchr/testify/require"
)

var katDir = filepath.Join("testdata", "kat")

// katKeystorePassword encrypts the V3 keystore a case exports. Test data only.
const katKeystorePassword = "kat-test-only"

type katInput struct {
	Path     string `json:"path"`
	Mnemonic string `json:"mnemonic"`
}

type katCase struct {
	Name      string     `json:"name"`
	Inputs    []katInput `json:"inputs"`
	Keys      []string   `json:"keys"`
	VaultID   string     `json:"vaultId"`
	Threshold int        `json:"threshold"`
	RequestID string     `json:"requestId"`
	HDCSV     string     `json:"hdCsv"`
	Keystore  bool       `json:"keystore"`
	API       bool       `json:"api"`
	Expect    struct {
		Vault    string   `json:"vault"`
		HD       string   `json:"hd"`
		Warnings []string `json:"warnings"`
		Error    string   `json:"error"`
	} `json:"expect"`
}

func (c katCase) needsMnemonic() bool {
	return slices.ContainsFunc(c.Inputs, func(in katInput) bool { return in.Mnemonic != "" })
}

type katExpected struct {
	Vaults map[string]katVault `json:"vaults"`
	// NegativeVaults are vaults whose keys the tool reconstructs in a negative case and must
	// refuse; only their keys are used, to check that no output contains them.
	NegativeVaults map[string]katVault `json:"negativeVaults"`
	HD             map[string]struct {
		Rows []katHDRow `json:"rows"`
	} `json:"hd"`
}

// katVault is the reference's expected output for one vault.
type katVault struct {
	ECDSA struct {
		PrivateKey      string `json:"privateKey"`
		EthereumAddress string `json:"ethereumAddress"`
		BitcoinWIF      struct {
			Mainnet string `json:"mainnet"`
			Testnet string `json:"testnet"`
		} `json:"bitcoinWIF"`
	} `json:"ecdsa"`
	EdDSA *struct {
		PrivateKey    string `json:"privateKey"`
		PublicKey     string `json:"publicKey"`
		XRPLAddress   string `json:"xrplAddress"`
		SolanaAddress string `json:"solanaAddress"`
	} `json:"eddsa"`
}

// katHDRow is one HD addresses CSV row as the tool writes it back with the derived keys.
type katHDRow struct {
	Address    string `json:"address"`
	Xpub       string `json:"xpub"`
	Path       string `json:"path"`
	Algorithm  string `json:"algorithm"`
	Curve      string `json:"curve"`
	PublicKey  string `json:"publicKey"`
	PrivateKey string `json:"privateKey"`
	WIF        string `json:"wif"`
}

// katOutput is everything a recovery shows the operator, in one shape for the CLI and the API.
type katOutput struct {
	Address         string
	ECDSAPrivateKey string
	TestnetWIF      string
	MainnetWIF      string
	EdDSAPrivateKey string
	EdDSAPublicKey  string
	XRPLAddress     string
	SolanaAddress   string
	HD              []katHDRow
}

func loadKAT(t *testing.T) ([]katCase, katExpected) {
	t.Helper()
	var cases struct {
		FormatVersion int       `json:"formatVersion"`
		Cases         []katCase `json:"cases"`
	}
	raw, err := os.ReadFile(filepath.Join(katDir, "cases.json"))
	require.NoError(t, err)
	require.NoError(t, json.Unmarshal(raw, &cases))
	require.Equal(t, 1, cases.FormatVersion)
	require.NotEmpty(t, cases.Cases)

	var expected katExpected
	raw, err = os.ReadFile(filepath.Join(katDir, "expected.json"))
	require.NoError(t, err)
	require.NoError(t, json.Unmarshal(raw, &expected))
	return cases.Cases, expected
}

// want builds the expected output of a positive case from expected.json.
func (e katExpected) want(t *testing.T, c katCase) katOutput {
	t.Helper()
	v, ok := e.Vaults[c.Expect.Vault]
	require.True(t, ok, "expected.json has no vault %s", c.Expect.Vault)
	out := katOutput{
		Address:         v.ECDSA.EthereumAddress,
		ECDSAPrivateKey: v.ECDSA.PrivateKey,
		TestnetWIF:      v.ECDSA.BitcoinWIF.Testnet,
		MainnetWIF:      v.ECDSA.BitcoinWIF.Mainnet,
	}
	if v.EdDSA != nil {
		out.EdDSAPrivateKey = v.EdDSA.PrivateKey
		out.EdDSAPublicKey = v.EdDSA.PublicKey
		out.XRPLAddress = v.EdDSA.XRPLAddress
		out.SolanaAddress = v.EdDSA.SolanaAddress
	}
	if c.Expect.HD != "" {
		h, ok := e.HD[c.Expect.HD]
		require.True(t, ok, "expected.json has no HD set %s", c.Expect.HD)
		out.HD = h.Rows
	}
	return out
}

// secrets lists every key expected.json holds, for checking that a failed run printed none.
func (e katExpected) secrets() []string {
	var s []string
	all := make([]katVault, 0, len(e.Vaults)+len(e.NegativeVaults))
	for _, v := range e.Vaults {
		all = append(all, v)
	}
	for _, v := range e.NegativeVaults {
		all = append(all, v)
	}
	for _, v := range all {
		s = append(s, v.ECDSA.PrivateKey, v.ECDSA.BitcoinWIF.Mainnet, v.ECDSA.BitcoinWIF.Testnet)
		if v.EdDSA != nil {
			s = append(s, v.EdDSA.PrivateKey)
		}
	}
	return s
}

func requireNoKeys(t *testing.T, e katExpected, out string) {
	t.Helper()
	for _, secret := range e.secrets() {
		require.NotContains(t, out, secret, "a failed recovery must not print a key")
	}
	require.NotContains(t, out, "Recovered ECDSA private key")
	require.NotContains(t, out, "Recovered EdDSA private key")
}

func katPath(rel string) string { return filepath.Join(katDir, filepath.FromSlash(rel)) }

// requireKeystore decrypts an exported V3 keystore with the test password and checks that it holds
// the expected ECDSA key. The cleartext address in the file is filled from the address the tool
// printed, so on its own it says nothing about the encrypted key.
func requireKeystore(t *testing.T, path string, want katOutput) {
	t.Helper()
	raw, err := os.ReadFile(path)
	require.NoError(t, err)
	key, err := keystore.DecryptKey(raw, katKeystorePassword)
	require.NoError(t, err, "the exported keystore does not decrypt with the test password")
	require.Equal(t, want.ECDSAPrivateKey, hex.EncodeToString(crypto.FromECDSA(key.PrivateKey)),
		"the exported keystore holds another key")
	wantAddress := strings.ToLower(strings.TrimPrefix(want.Address, "0x"))
	require.Equal(t, wantAddress, strings.ToLower(strings.TrimPrefix(key.Address.Hex(), "0x")))
	var ks struct {
		Address string `json:"address"`
	}
	require.NoError(t, json.Unmarshal(raw, &ks))
	require.Equal(t, wantAddress, ks.Address)
}

// copyHDCSV copies the case's HD CSV into a temp dir: the tool writes its output next to it.
func copyHDCSV(t *testing.T, c katCase) string {
	t.Helper()
	raw, err := os.ReadFile(katPath(c.HDCSV))
	require.NoError(t, err)
	path := filepath.Join(t.TempDir(), filepath.Base(c.HDCSV))
	require.NoError(t, os.WriteFile(path, raw, 0o600))
	return path
}

func readRecoveredCSV(t *testing.T, path string) []katHDRow {
	t.Helper()
	f, err := os.Open(path)
	require.NoError(t, err)
	defer f.Close()
	rows, err := csv.NewReader(f).ReadAll()
	require.NoError(t, err)
	require.Equal(t, hd.OutputColumns, rows[0])
	out := make([]katHDRow, 0, len(rows)-1)
	for _, r := range rows[1:] {
		out = append(out, katHDRow{
			Address: r[0], Xpub: r[1], Path: r[2], Algorithm: r[3], Curve: r[4],
			PublicKey: r[6], PrivateKey: r[7], WIF: r[8],
		})
	}
	return out
}

// --- CLI, in process ----------------------------------------------------------------------------

// katRunCLI runs a case the way main.go does after the prompts: one Discover, a listing pass and
// a recovery pass of runTool, then the same derivations main.go prints. It returns the output,
// everything runTool printed and the error.
func katRunCLI(t *testing.T, c katCase) (katOutput, string, error) {
	t.Helper()
	var files []ui.VaultsDataFile
	for _, in := range c.Inputs {
		files = append(files, ui.VaultsDataFile{File: katPath(in.Path), Mnemonics: in.Mnemonic})
	}
	var keys [][]byte
	for _, k := range c.Keys {
		raw, err := os.ReadFile(katPath(k))
		require.NoError(t, err)
		keys = append(keys, raw)
	}

	var (
		out          katOutput
		ecSK, edSK   []byte
		address      string
		err          error
		discoveryErr error
	)
	printed := captureStdout(t, func() {
		inputs, derr := recoverypipeline.Discover(files, recoverypipeline.ErrorPresentation{})
		if derr != nil {
			inputs.Close()
			discoveryErr = derr
			return
		}
		defer inputs.Close()
		if _, _, _, _, _, err = runTool(inputs, "", -1, false, c.RequestID, c.Threshold, "", "", keys); err != nil {
			return
		}
		address, ecSK, edSK, _, _, err = runTool(inputs, c.VaultID, -1, false, c.RequestID, c.Threshold, "", "", keys)
	})
	if discoveryErr != nil {
		return out, printed, discoveryErr
	}
	if err != nil {
		return out, printed, err
	}

	// What main.go prints after a successful recovery.
	out.Address = address
	out.ECDSAPrivateKey = hex.EncodeToString(ecSK)
	out.TestnetWIF = wif.ToBitcoinWIF(ecSK, true, true)
	out.MainnetWIF = wif.ToBitcoinWIF(ecSK, false, true)
	if edSK != nil {
		out.EdDSAPrivateKey = hex.EncodeToString(edSK)
		_, edPK, perr := edwards.PrivKeyFromScalar(edSK)
		require.NoError(t, perr)
		pub := edPK.SerializeCompressed()
		out.EdDSAPublicKey = hex.EncodeToString(pub)
		out.XRPLAddress, err = xrpl.DeriveXRPLAddress(pub)
		require.NoError(t, err)
		out.SolanaAddress, err = solana.DeriveSolanaAddress(pub)
		require.NoError(t, err)
	}
	if c.HDCSV != "" {
		csvPath := copyHDCSV(t, c)
		var hdErr error
		printed += captureStdout(t, func() { hdErr = processHDAddressRecovery(csvPath, ecSK, edSK) })
		require.NoError(t, hdErr)
		out.HD = readRecoveredCSV(t, hd.DeriveOutputPath(csvPath))
	}
	return out, printed, nil
}

// --- browser API, through httptest --------------------------------------------------------------

// katRunAPI posts a case to /api/recover as the page does. JSON files go first, with one
// "mnemonics" value each in the same order, which is how the server pairs them.
func katRunAPI(t *testing.T, c katCase) (katOutput, web.RecoveryResult, int, string) {
	t.Helper()
	// The server exports a keystore under its working directory; keep it out of the source tree.
	var srv *web.Server
	var err error
	if c.Keystore {
		wd, werr := os.Getwd()
		require.NoError(t, werr)
		t.Chdir(t.TempDir())
		srv, err = web.NewServer(web.ServerConfig{})
		t.Chdir(wd)
	} else {
		srv, err = web.NewServer(web.ServerConfig{})
	}
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, srv.Stop()) })

	inputs := slices.Clone(c.Inputs)
	slices.SortStableFunc(inputs, func(a, b katInput) int {
		switch {
		case a.Mnemonic != "" && b.Mnemonic == "":
			return -1
		case a.Mnemonic == "" && b.Mnemonic != "":
			return 1
		}
		return 0
	})

	var body bytes.Buffer
	mw := multipart.NewWriter(&body)
	addFile := func(field, path string) {
		raw, err := os.ReadFile(path)
		require.NoError(t, err)
		part, err := mw.CreateFormFile(field, filepath.Base(path))
		require.NoError(t, err)
		_, err = part.Write(raw)
		require.NoError(t, err)
	}
	for _, in := range inputs {
		addFile("files", katPath(in.Path))
	}
	for _, in := range inputs {
		if in.Mnemonic != "" {
			require.NoError(t, mw.WriteField("mnemonics", in.Mnemonic))
		}
	}
	require.LessOrEqual(t, len(c.Keys), 1, "the browser UI takes one ML-KEM key")
	for _, k := range c.Keys {
		addFile("privateKeyFile", katPath(k))
	}
	if c.HDCSV != "" {
		addFile("hdAddressesCSV", katPath(c.HDCSV))
	}
	require.NoError(t, mw.WriteField("vaultId", c.VaultID))
	if c.Threshold > 0 {
		require.NoError(t, mw.WriteField("quorumOverride", strconv.Itoa(c.Threshold)))
	}
	if c.RequestID != "" {
		require.NoError(t, mw.WriteField("requestIdOverride", c.RequestID))
	}
	if c.Keystore {
		require.NoError(t, mw.WriteField("exportFile", "wallet.json"))
		require.NoError(t, mw.WriteField("password", katKeystorePassword))
	}
	require.NoError(t, mw.Close())

	req := httptest.NewRequest(http.MethodPost, "/api/recover", &body)
	req.Header.Set("Content-Type", mw.FormDataContentType())
	rec := httptest.NewRecorder()
	srv.Handler(0).ServeHTTP(rec, req)

	raw, err := io.ReadAll(rec.Body)
	require.NoError(t, err)
	var res web.RecoveryResult
	if rec.Code == http.StatusOK {
		require.NoError(t, json.Unmarshal(raw, &res), string(raw))
	}
	out := katOutput{
		Address: res.Address, ECDSAPrivateKey: res.EcdsaPrivateKey,
		TestnetWIF: res.TestnetWIF, MainnetWIF: res.MainnetWIF,
		EdDSAPrivateKey: res.EddsaPrivateKey, EdDSAPublicKey: res.EddsaPublicKey,
		XRPLAddress: res.XRPLAddress, SolanaAddress: res.SolanaAddress,
	}
	for _, r := range res.HDAddresses {
		out.HD = append(out.HD, katHDRow{
			Address: r.Address, Path: r.Path, Algorithm: r.Algorithm, Curve: r.Curve,
			PublicKey: r.PublicKey, PrivateKey: r.PrivateKey, WIF: r.WIF,
		})
	}
	return out, res, rec.Code, string(raw)
}

// withoutXpub drops the xpub column, which the API does not return.
func withoutXpub(rows []katHDRow) []katHDRow {
	out := slices.Clone(rows)
	for i := range out {
		out[i].Xpub = ""
	}
	return out
}

var warningCodeRe = regexp.MustCompile(`\[([a-z]+\.[a-z-]+)\]`)

func warningCodes(lines ...string) []string {
	var codes []string
	for _, l := range lines {
		for _, m := range warningCodeRe.FindAllStringSubmatch(l, -1) {
			codes = append(codes, m[1])
		}
	}
	return codes
}

// --- printed CLI output -------------------------------------------------------------------------

var (
	ansiRe     = regexp.MustCompile(`\x1b\[[0-9;?]*[A-Za-z]`)
	katFieldRe = map[string]*regexp.Regexp{
		"Address":         regexp.MustCompile(`(?m)^(0x[0-9a-fA-F]{40})\s*$`),
		"ECDSAPrivateKey": regexp.MustCompile(`Recovered ECDSA private key \(for MetaMask, Phantom, TronLink\): (\S+)`),
		"TestnetWIF":      regexp.MustCompile(`Recovered testnet WIF \(for BTC/Electrum Wallet\): (\S+)`),
		"MainnetWIF":      regexp.MustCompile(`Recovered mainnet WIF \(for BTC/Electrum Wallet\): (\S+)`),
		"EdDSAPrivateKey": regexp.MustCompile(`Recovered EdDSA private key: (\S+)`),
		"EdDSAPublicKey":  regexp.MustCompile(`Recovered EdDSA public key: (\S+)`),
		"XRPLAddress":     regexp.MustCompile(`XRP Address: (\S+)`),
		"SolanaAddress":   regexp.MustCompile(`Solana Address: (\S+)`),
	}
)

// parsePrinted reads the recovered fields from what the CLI printed.
func parsePrinted(out string) katOutput {
	out = ansiRe.ReplaceAllString(out, "")
	field := func(name string) string {
		m := katFieldRe[name].FindAllStringSubmatch(out, -1)
		if len(m) != 1 {
			return ""
		}
		return m[0][1]
	}
	return katOutput{
		Address: field("Address"), ECDSAPrivateKey: field("ECDSAPrivateKey"),
		TestnetWIF: field("TestnetWIF"), MainnetWIF: field("MainnetWIF"),
		EdDSAPrivateKey: field("EdDSAPrivateKey"), EdDSAPublicKey: field("EdDSAPublicKey"),
		XRPLAddress: field("XRPLAddress"), SolanaAddress: field("SolanaAddress"),
	}
}

// --- the tests ----------------------------------------------------------------------------------

func TestKAT(t *testing.T) {
	cases, expected := loadKAT(t)
	for _, c := range cases {
		t.Run(c.Name, func(t *testing.T) {
			cliOut, cliPrinted, cliErr := katRunCLI(t, c)

			var apiOut katOutput
			var apiRes web.RecoveryResult
			var apiCode int
			var apiBody string
			if c.API {
				apiOut, apiRes, apiCode, apiBody = katRunAPI(t, c)
			}

			if c.Expect.Error != "" {
				require.Error(t, cliErr)
				require.Contains(t, cliErr.Error(), c.Expect.Error)
				require.Equal(t, katOutput{}, cliOut)
				requireNoKeys(t, expected, cliPrinted)
				if c.API {
					require.False(t, apiRes.Success, apiBody)
					require.Contains(t, apiRes.ErrorMessage+apiBody, c.Expect.Error)
					require.Equal(t, katOutput{}, apiOut)
					requireNoKeys(t, expected, apiBody)
				}
				return
			}

			want := expected.want(t, c)
			require.NoError(t, cliErr, cliPrinted)
			require.Equal(t, want, cliOut, "CLI output differs from the independent reference")
			for _, code := range c.Expect.Warnings {
				require.Contains(t, warningCodes(cliPrinted), code)
			}

			if !c.API {
				return
			}
			require.Equal(t, http.StatusOK, apiCode, apiBody)
			require.True(t, apiRes.Success, apiRes.ErrorMessage)
			require.Empty(t, apiRes.HDError)
			wantAPI := want
			wantAPI.HD = withoutXpub(want.HD)
			require.Equal(t, wantAPI, apiOut, "API output differs from the independent reference")

			// The CLI and the browser API show the same thing.
			cliCompare := cliOut
			cliCompare.HD = withoutXpub(cliOut.HD)
			require.Equal(t, cliCompare, apiOut, "CLI and API outputs differ")
			if c.Keystore {
				require.NotEmpty(t, apiRes.ExportedKsFile, "the API exported no keystore")
				requireKeystore(t, apiRes.ExportedKsFile, want)
			}
			for _, code := range c.Expect.Warnings {
				require.Contains(t, warningCodes(apiRes.Warnings...), code)
			}
		})
	}
}

// TestKAT_CLIProcess runs the real CLI (this test binary in CLI mode, see TestMain) on every case
// that needs no typed phrase, and compares what it prints. The phrase prompt needs a terminal,
// so cases with mnemonic inputs are covered here in process (TestKAT) and against a built binary
// by testdata/kat/run-binary.py.
func TestKAT_CLIProcess(t *testing.T) {
	cases, expected := loadKAT(t)
	ran := 0
	for _, c := range cases {
		if c.needsMnemonic() {
			continue
		}
		ran++
		t.Run(c.Name, func(t *testing.T) {
			dir := t.TempDir()
			args := []string{"-vault-id", c.VaultID}
			for _, k := range c.Keys {
				abs, err := filepath.Abs(katPath(k))
				require.NoError(t, err)
				args = append(args, "-keys", abs)
			}
			if c.Threshold > 0 {
				args = append(args, "-threshold", strconv.Itoa(c.Threshold))
			}
			if c.RequestID != "" {
				args = append(args, "-request-id", c.RequestID)
			}
			var csvPath string
			if c.HDCSV != "" {
				csvPath = copyHDCSV(t, c)
				args = append(args, "-addresses-csv", csvPath)
			}
			if c.Keystore {
				args = append(args, "-export", filepath.Join(dir, "wallet.json"), "-password", katKeystorePassword)
			}
			for _, in := range c.Inputs {
				abs, err := filepath.Abs(katPath(in.Path))
				require.NoError(t, err)
				args = append(args, abs)
			}

			out, code := runCLI(t, dir, args...)

			if c.Expect.Error != "" {
				require.Equal(t, 1, code, out)
				require.Contains(t, out, c.Expect.Error)
				requireNoKeys(t, expected, out)
				return
			}
			require.Equal(t, 0, code, out)
			want := expected.want(t, c)
			got := parsePrinted(out)
			if c.HDCSV != "" {
				got.HD = readRecoveredCSV(t, hd.DeriveOutputPath(csvPath))
			}
			require.Equal(t, want, got, "printed CLI output differs from the independent reference")
			for _, code := range c.Expect.Warnings {
				require.Contains(t, warningCodes(out), code)
			}
			if c.Keystore {
				requireKeystore(t, filepath.Join(dir, "wallet.json"), want)
			}
		})
	}
	require.NotZero(t, ran)
}

// TestKAT_Coverage keeps the set honest: every vault and HD set in expected.json is recovered by
// at least one positive case, and the negative cases cover each failure the ticket names.
func TestKAT_Coverage(t *testing.T) {
	cases, expected := loadKAT(t)
	vaults, hdSets := map[string]bool{}, map[string]bool{}
	names := map[string]bool{}
	for _, c := range cases {
		names[c.Name] = true
		if c.Expect.Vault != "" {
			vaults[c.Expect.Vault] = true
		}
		if c.Expect.HD != "" {
			hdSets[c.Expect.HD] = true
		}
	}
	for id := range expected.Vaults {
		require.True(t, vaults[id], "no case recovers vault %s", id)
	}
	require.NotEmpty(t, expected.NegativeVaults, "expected.json lists no negative vault keys to check outputs against")
	for id := range expected.HD {
		require.True(t, hdSets[id], "no case derives HD set %s", id)
	}
	for _, n := range []string{
		"neg-below-threshold", "neg-wrong-mnemonic", "neg-wrong-mlkem-key", "neg-truncated-dr",
		"neg-tampered-dr", "neg-unsupported-version", "neg-pubkey-mismatch-ecdsa", "neg-pubkey-mismatch-eddsa",
		"neg-pubkey-mismatch-mobile", "neg-vs-bundle-ambiguous",
	} {
		require.True(t, names[n], "missing negative case %s", n)
	}
}
