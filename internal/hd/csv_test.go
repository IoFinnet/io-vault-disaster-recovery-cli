// Copyright (C) 2025 io finnet group, inc.
// SPDX-License-Identifier: AGPL-3.0-or-later
// Full license text available in LICENSE file in repository root.

package hd

import (
	"bytes"
	"encoding/csv"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/IoFinnet/io-vault-disaster-recovery-cli/internal/fileutils"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestDeriveOutputPath(t *testing.T) {
	tests := []struct {
		name     string
		input    string
		expected string
	}{
		{"simple csv", "input.csv", "input_recovered.csv"},
		{"no extension", "addresses", "addresses_recovered"},
		{"path with directory", "/path/to/file.csv", "/path/to/file_recovered.csv"},
		{"relative path", "./data/addresses.csv", "./data/addresses_recovered.csv"},
		{"uppercase extension", "INPUT.CSV", "INPUT_recovered.CSV"},
		{"multiple dots", "my.file.csv", "my.file_recovered.csv"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			result := DeriveOutputPath(tc.input)
			assert.Equal(t, tc.expected, result)
		})
	}
}

func TestParseCSV_Valid(t *testing.T) {
	// Create a temporary CSV file
	content := `address,xpub,path,algorithm,curve,flags
addr1,xpub661MyMwAqRbcFtXgS5sYJABqqG9YLmC4Q1Rdap9gSE8NqtwybGhePY2gZ29ESFjqJoCu1Rupje8YtGqsefD265TMg7usUDFdp6W1EGMcet8,m/0,ECDSA,secp256k1,0
addr2,xpub661MyMwAqRbcEfDLGwPuHzSC8rjZoxf5VN8hQ2M3WrdkC1YBT7ZNdVjxQ1RhVSJkxp8cX18QAvrLqswNzrS6h8SQqkTqaBdDYtbpE1unwma,m/44/0/0,EDDSA,Edwards25519,1
`
	tmpFile := createTempCSV(t, content)
	defer os.Remove(tmpFile)

	records, err := ParseCSV(tmpFile)
	require.NoError(t, err)
	require.Len(t, records, 2)

	// Check first record
	assert.Equal(t, "addr1", records[0].Address)
	assert.Equal(t, AlgorithmECDSA, records[0].Algorithm)
	assert.Equal(t, CurveSecp256k1, records[0].Curve)
	assert.Equal(t, "m/0", records[0].Path)
	assert.Equal(t, 0, records[0].Flags)

	// Check second record
	assert.Equal(t, "addr2", records[1].Address)
	assert.Equal(t, AlgorithmEDDSA, records[1].Algorithm)
	assert.Equal(t, CurveEdwards25519, records[1].Curve)
	assert.Equal(t, "m/44/0/0", records[1].Path)
	assert.Equal(t, 1, records[1].Flags)
}

func TestParseCSV_CaseInsensitiveHeaders(t *testing.T) {
	content := `ADDRESS,XPUB,PATH,ALGORITHM,CURVE,FLAGS
addr1,xpub661MyMwAqRbcFtXgS5sYJABqqG9YLmC4Q1Rdap9gSE8NqtwybGhePY2gZ29ESFjqJoCu1Rupje8YtGqsefD265TMg7usUDFdp6W1EGMcet8,m/0,ecdsa,SECP256K1,0
`
	tmpFile := createTempCSV(t, content)
	defer os.Remove(tmpFile)

	records, err := ParseCSV(tmpFile)
	require.NoError(t, err)
	require.Len(t, records, 1)

	assert.Equal(t, "addr1", records[0].Address)
	assert.Equal(t, AlgorithmECDSA, records[0].Algorithm)
	assert.Equal(t, CurveSecp256k1, records[0].Curve)
}

func TestParseCSV_MissingColumn(t *testing.T) {
	content := `address,xpub,path,algorithm,flags
addr1,xpub123,m/0,ECDSA,0
`
	tmpFile := createTempCSV(t, content)
	defer os.Remove(tmpFile)

	_, err := ParseCSV(tmpFile)
	require.Error(t, err)
	assert.ErrorIs(t, err, ErrCSVMissingColumn)
	assert.Contains(t, err.Error(), "curve")
}

func TestParseCSV_InvalidAlgorithm(t *testing.T) {
	content := `address,xpub,path,algorithm,curve,flags
addr1,xpub123,m/0,INVALID,secp256k1,0
`
	tmpFile := createTempCSV(t, content)
	defer os.Remove(tmpFile)

	_, err := ParseCSV(tmpFile)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "invalid algorithm")
	assert.Contains(t, err.Error(), "row 2")
}

func TestParseCSV_InvalidCurve(t *testing.T) {
	content := `address,xpub,path,algorithm,curve,flags
addr1,xpub123,m/0,ECDSA,unknown,0
`
	tmpFile := createTempCSV(t, content)
	defer os.Remove(tmpFile)

	_, err := ParseCSV(tmpFile)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "invalid curve")
	assert.Contains(t, err.Error(), "row 2")
}

func TestParseCSV_RejectsKeysNotInVaultBackup(t *testing.T) {
	tests := []struct {
		name     string
		row      string
		expected string
	}{
		{"SCHNORR", "addr1,xpub123,m/86/0/0/0/0,SCHNORR,secp256k1,0", "invalid algorithm"},
		{"P-256", "addr1,xpub123,m/0,ECDSA,P-256,0", "invalid curve"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			tmpFile := createTempCSV(t, "address,xpub,path,algorithm,curve,flags\n"+tc.row+"\n")
			defer os.Remove(tmpFile)

			_, err := ParseCSV(tmpFile)
			require.Error(t, err)
			assert.Contains(t, err.Error(), tc.expected)
			assert.Contains(t, err.Error(), "row 2")
		})
	}
}

func TestParseCSV_InvalidAlgorithmCurveCombination(t *testing.T) {
	content := `address,xpub,path,algorithm,curve,flags
addr1,xpub123,m/0,ECDSA,Edwards25519,0
`
	tmpFile := createTempCSV(t, content)
	defer os.Remove(tmpFile)

	_, err := ParseCSV(tmpFile)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "unsupported algorithm/curve")
	assert.Contains(t, err.Error(), "row 2")
}

func TestParseCSV_InvalidFlags(t *testing.T) {
	content := `address,xpub,path,algorithm,curve,flags
addr1,xpub123,m/0,ECDSA,secp256k1,not_a_number
`
	tmpFile := createTempCSV(t, content)
	defer os.Remove(tmpFile)

	_, err := ParseCSV(tmpFile)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "invalid flags")
	assert.Contains(t, err.Error(), "row 2")
}

func TestParseCSV_EmptyFlags(t *testing.T) {
	content := `address,xpub,path,algorithm,curve,flags
addr1,xpub661MyMwAqRbcFtXgS5sYJABqqG9YLmC4Q1Rdap9gSE8NqtwybGhePY2gZ29ESFjqJoCu1Rupje8YtGqsefD265TMg7usUDFdp6W1EGMcet8,m/0,ECDSA,secp256k1,
`
	tmpFile := createTempCSV(t, content)
	defer os.Remove(tmpFile)

	records, err := ParseCSV(tmpFile)
	require.NoError(t, err)
	require.Len(t, records, 1)
	assert.Equal(t, 0, records[0].Flags)
}

func TestParseCSV_FileNotFound(t *testing.T) {
	_, err := ParseCSV("/nonexistent/path/to/file.csv")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "not found")
}

func TestWriteCSV(t *testing.T) {
	records := []DerivedRecord{
		{
			AddressRecord: AddressRecord{
				Address:   "addr1",
				Xpub:      "xpub123",
				Path:      "m/0",
				Algorithm: AlgorithmECDSA,
				Curve:     CurveSecp256k1,
				Flags:     0,
			},
			PublicKey:  "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798",
			PrivateKey: "0000000000000000000000000000000000000000000000000000000000000001",
		},
		{
			AddressRecord: AddressRecord{
				Address:   "addr2",
				Xpub:      "xpub456",
				Path:      "m/44/0/0",
				Algorithm: AlgorithmEDDSA,
				Curve:     CurveEdwards25519,
				Flags:     1,
			},
			PublicKey:  "da65f1ed202cff9216443248fabe11f48ac0b816cf049e557c059e806204bdeb",
			PrivateKey: "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
		},
	}

	tmpFile := filepath.Join(t.TempDir(), "output.csv")
	err := WriteCSV(tmpFile, records)
	require.NoError(t, err)

	// Read and verify the file content
	content, err := os.ReadFile(tmpFile)
	require.NoError(t, err)

	lines := strings.Split(strings.TrimSpace(string(content)), "\n")
	require.Len(t, lines, 3) // header + 2 records

	// Check header
	assert.Equal(t, "address,xpub,path,algorithm,curve,flags,publickey,privatekey,wif", lines[0])

	// Check first data row
	assert.Contains(t, lines[1], "addr1")
	assert.Contains(t, lines[1], "ECDSA")
	assert.Contains(t, lines[1], "secp256k1")
	assert.Contains(t, lines[1], "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798")

	// Check second data row
	assert.Contains(t, lines[2], "addr2")
	assert.Contains(t, lines[2], "EDDSA")
	assert.Contains(t, lines[2], "Edwards25519")
}

func TestInputOutputColumns(t *testing.T) {
	// Verify the column names match expected
	expectedInput := []string{"address", "xpub", "path", "algorithm", "curve", "flags"}
	expectedOutput := []string{"address", "xpub", "path", "algorithm", "curve", "flags", "publickey", "privatekey", "wif"}

	assert.Equal(t, expectedInput, InputColumns)
	assert.Equal(t, expectedOutput, OutputColumns)
}

// Helper function to create a temporary CSV file
func createTempCSV(t *testing.T, content string) string {
	t.Helper()
	tmpFile := filepath.Join(t.TempDir(), "test.csv")
	err := os.WriteFile(tmpFile, []byte(content), 0644)
	require.NoError(t, err)
	return tmpFile
}

func TestWriteCSV_RefusesToOverwriteExistingFile(t *testing.T) {
	existing := filepath.Join(t.TempDir(), "output.csv")
	require.NoError(t, os.WriteFile(existing, []byte("keep me"), 0644))

	err := WriteCSV(existing, nil)

	require.Error(t, err)
	content, readErr := os.ReadFile(existing)
	require.NoError(t, readErr)
	assert.Equal(t, "keep me", string(content))
}

func TestParseCSVReader_Valid(t *testing.T) {
	input := "address,xpub,path,algorithm,curve,flags\naddr1," + testXpubECDSA + ",m/0,ecdsa,secp256k1,0\n"

	records, err := ParseCSVReader(strings.NewReader(input))

	require.NoError(t, err)
	require.Len(t, records, 1)
	assert.Equal(t, "addr1", records[0].Address)
}

func TestSpreadsheetSafe(t *testing.T) {
	for in, want := range map[string]string{
		"=HYPERLINK(\"http://x\")": "'=HYPERLINK(\"http://x\")",
		"+1":                       "'+1",
		"-1+2":                     "'-1+2",
		"@SUM(A1)":                 "'@SUM(A1)",
		"\tx":                      "' x",
		"\rx":                      "' x",
		"":                         "",
		"0x7E5F4552091A69125d5DfCb7b8C2659029395Bdf": "0x7E5F4552091A69125d5DfCb7b8C2659029395Bdf",
		"bc1qexample":                   "bc1qexample",
		"m/44'/60'/0'/0":                "m/44'/60'/0'/0",
		"xpub6CUGRUon":                  "xpub6CUGRUon",
		"a;=WEBSERVICE(CHAR(104)&C2);b": "'a =WEBSERVICE(CHAR(104)&C2) b",
		"addr\n=1+1":                    "'addr =1+1",
		"bitcoincash:qq0123":            "bitcoincash:qq0123",
	} {
		require.Equal(t, want, spreadsheetSafe(in), in)
	}
}

// Untrusted cells copied from the input CSV are defused; derived keys are written as they are; an
// existing output file is never replaced.
func TestWriteCSVSafeAndNew(t *testing.T) {
	dir := t.TempDir()
	out := filepath.Join(dir, "addresses_recovered.csv")
	rec := DerivedRecord{
		AddressRecord: AddressRecord{Address: "=cmd|' /C calc'!A0", Xpub: "xpub-test", Path: "m/0", Algorithm: "ECDSA", Curve: "secp256k1"},
		PublicKey:     "02" + strings.Repeat("ab", 32),
		PrivateKey:    strings.Repeat("cd", 32),
		WIF:           "KwDiBf89QgGbjEhKnhXJuH7LrciVrZi3qYjgd9M7rFU73sVHnoWn",
	}
	require.NoError(t, WriteCSV(out, []DerivedRecord{rec}))
	raw, err := os.ReadFile(out)
	require.NoError(t, err)
	rows, err := csv.NewReader(bytes.NewReader(raw)).ReadAll()
	require.NoError(t, err)
	require.Len(t, rows, 2)
	require.Equal(t, "'=cmd|' /C calc'!A0", rows[1][0])
	require.Equal(t, []string{rec.PublicKey, rec.PrivateKey, rec.WIF}, rows[1][6:9])
	if runtime.GOOS != "windows" {
		fi, err := os.Stat(out)
		require.NoError(t, err)
		require.Equal(t, os.FileMode(0o600), fi.Mode().Perm())
	}

	require.ErrorIs(t, WriteCSV(out, []DerivedRecord{rec}), fileutils.ErrExists)
	again, err := os.ReadFile(out)
	require.NoError(t, err)
	require.Equal(t, raw, again)
}

// The CSV text matches what encoding/csv would write for the same rows, quoting included.
func TestAppendCSVRowMatchesEncodingCSV(t *testing.T) {
	rows := [][]string{
		{"a", "b,c", `d"e`, " lead", "\ttab", "", `\.`, "line\nbreak", "plain"},
		{"\vv", "\ff", "\u00a0nbsp", "\u0085nel", "\u3000ideo", "\u2028ls", "x\u00a0"},
		{"0x" + strings.Repeat("ab", 20), "m/0/1", "ECDSA", "secp256k1", "-1", "02ff", "cd", "Kx"},
	}
	var want bytes.Buffer
	w := csv.NewWriter(&want)
	require.NoError(t, w.WriteAll(rows))
	var got []byte
	for _, r := range rows {
		got = appendCSVRow(got, r)
	}
	require.Equal(t, want.String(), string(got))
}

// A semicolon in an untrusted address cannot split the line into a formula cell in a ";" locale.
func TestWriteCSVSemicolonLocale(t *testing.T) {
	out := filepath.Join(t.TempDir(), "out.csv")
	rec := DerivedRecord{AddressRecord: AddressRecord{Address: "a;=WEBSERVICE(CHAR(104)&C2);b", Path: "m/0"}, PrivateKey: strings.Repeat("cd", 32)}
	require.NoError(t, WriteCSV(out, []DerivedRecord{rec}))
	raw, err := os.ReadFile(out)
	require.NoError(t, err)
	for _, line := range strings.Split(string(raw), "\n") {
		for _, cell := range strings.Split(line, ";") {
			require.False(t, strings.HasPrefix(strings.TrimLeft(cell, `"`), "="), "a cell starts a formula when split on ';': %q", line)
		}
	}
}

// Formulas behind leading whitespace or in fullwidth form are defused too; valid values are not.
func TestSpreadsheetSafeWhitespaceAndFullwidth(t *testing.T) {
	for in, want := range map[string]string{
		" =1+1":        "' =1+1",
		"\u00a0=1+1":   "'\u00a0=1+1",
		"\u3000+1":     "'\u3000+1",
		"＝1+1":         "'＝1+1",
		"＋1":           "'＋1",
		"－1":           "'－1",
		"＠SUM(A1)":     "'＠SUM(A1)",
		" plain":       "' plain",
		"0xAbC":        "0xAbC",
		"rPEPPER7kfTD": "rPEPPER7kfTD",
	} {
		require.Equal(t, want, spreadsheetSafe(in), "%q", in)
	}
}

// The CSV buffer is sized so it never reallocates (a reallocation would leave an unwiped copy
// of the keys behind).
func TestBuildCSVDoesNotReallocate(t *testing.T) {
	recs := []DerivedRecord{{
		AddressRecord: AddressRecord{Address: `a"b,c;d`, Xpub: "x", Path: "m/0", Algorithm: "ECDSA", Curve: "secp256k1", Flags: -1},
		PublicKey:     strings.Repeat("ab", 33), PrivateKey: strings.Repeat("cd", 32), WIF: strings.Repeat("K", 52),
	}}
	buf, size := buildCSV(recs)
	require.Equal(t, size, cap(buf))
	require.LessOrEqual(t, len(buf), size)
}
