// Copyright (C) 2025 io finnet group, inc.
// SPDX-License-Identifier: AGPL-3.0-or-later
// Full license text available in LICENSE file in repository root.

package hd

import (
	"encoding/csv"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/IoFinnet/io-vault-disaster-recovery-cli/internal/fileutils"
	"github.com/IoFinnet/io-vault-disaster-recovery-cli/internal/limits"
)

// InputColumns defines the expected input CSV column names
var InputColumns = []string{"address", "xpub", "path", "algorithm", "curve", "flags"}

// OutputColumns defines the output CSV column names
var OutputColumns = []string{"address", "xpub", "path", "algorithm", "curve", "flags", "publickey", "privatekey", "wif"}

// ParseCSV reads an input CSV file and returns address records
func ParseCSV(filePath string) ([]AddressRecord, error) {
	file, err := os.Open(filePath)
	if err != nil {
		return nil, fmt.Errorf("addresses file not found: %s", filePath)
	}
	defer file.Close()

	return ParseCSVReader(file)
}

// ParseCSVReader reads input CSV content from r and returns address records. It reads at most
// limits.MaxCSVBytes and limits.MaxCSVRows address rows, refusing the file beyond either.
func ParseCSVReader(r io.Reader) ([]AddressRecord, error) {
	counted := &limitedReader{r: r, remaining: limits.MaxCSVBytes}
	reader := csv.NewReader(counted)

	// Read header row
	header, err := reader.Read()
	if err != nil {
		return nil, fmt.Errorf("failed to read CSV header: %w", err)
	}

	// Build column index map (case-insensitive)
	colIndex := make(map[string]int)
	for i, col := range header {
		colIndex[strings.ToLower(strings.TrimSpace(col))] = i
	}

	// Validate required columns exist
	for _, required := range InputColumns {
		if _, ok := colIndex[required]; !ok {
			return nil, fmt.Errorf("%w: %s", ErrCSVMissingColumn, required)
		}
	}

	// Read the records one by one, so the row limit stops a huge file before it is all in memory.
	var rows [][]string
	for {
		row, err := reader.Read()
		if err == io.EOF {
			break
		}
		if counted.exceeded {
			return nil, limits.Exceeded("the HD addresses CSV", limits.MaxCSVBytes, "")
		}
		if err != nil {
			return nil, fmt.Errorf("failed to read CSV: %w", err)
		}
		if len(rows) == limits.MaxCSVRows {
			return nil, limits.Exceeded("the number of rows in the HD addresses CSV", limits.MaxCSVRows, "rows")
		}
		rows = append(rows, row)
	}
	if counted.exceeded {
		return nil, limits.Exceeded("the HD addresses CSV", limits.MaxCSVBytes, "")
	}

	records := make([]AddressRecord, 0, len(rows))
	for rowNum, row := range rows {
		lineNum := rowNum + 2 // +1 for header, +1 for 1-based indexing

		if len(row) < len(InputColumns) {
			return nil, fmt.Errorf("%w at row %d: insufficient columns", ErrCSVInvalidFormat, lineNum)
		}

		// Parse algorithm
		alg, err := ParseAlgorithm(row[colIndex["algorithm"]])
		if err != nil {
			return nil, fmt.Errorf("invalid algorithm at row %d: %s", lineNum, row[colIndex["algorithm"]])
		}

		// Parse curve
		curve, err := ParseCurve(row[colIndex["curve"]])
		if err != nil {
			return nil, fmt.Errorf("invalid curve at row %d: %s", lineNum, row[colIndex["curve"]])
		}

		// Validate algorithm/curve combination
		if err := ValidateAlgorithmCurve(alg, curve); err != nil {
			return nil, fmt.Errorf("unsupported algorithm/curve at row %d: %s/%s", lineNum, alg, curve)
		}

		// Parse flags
		flagsStr := strings.TrimSpace(row[colIndex["flags"]])
		var flags int
		if flagsStr != "" {
			flags, err = strconv.Atoi(flagsStr)
			if err != nil {
				return nil, fmt.Errorf("invalid flags at row %d: %s", lineNum, flagsStr)
			}
		}

		records = append(records, AddressRecord{
			Address:   strings.TrimSpace(row[colIndex["address"]]),
			Xpub:      strings.TrimSpace(row[colIndex["xpub"]]),
			Path:      strings.TrimSpace(row[colIndex["path"]]),
			Algorithm: alg,
			Curve:     curve,
			Flags:     flags,
		})
	}

	return records, nil
}

// limitedReader reads at most remaining bytes from r and then reports EOF, recording that the
// input was longer, so the caller can tell a truncated file from a complete one.
type limitedReader struct {
	r         io.Reader
	remaining int64
	exceeded  bool
}

func (l *limitedReader) Read(p []byte) (int, error) {
	if l.remaining <= 0 {
		var probe [1]byte
		if n, _ := l.r.Read(probe[:]); n > 0 {
			l.exceeded = true
		}
		return 0, io.EOF
	}
	if int64(len(p)) > l.remaining {
		p = p[:l.remaining]
	}
	n, err := l.r.Read(p)
	l.remaining -= int64(n)
	return n, err
}

// WriteCSV writes derived records to the output CSV file. The file holds private keys, so it is
// written through fileutils.WriteToNewFile: owner-only, never over an existing file or link, and
// with no partial file left if writing fails. The CSV text is built in one buffer, sized up front
// so it is not reallocated, and overwritten once written. (The key strings in records cannot be
// overwritten: Go strings are immutable.)
//
// The columns copied from the input CSV (address, xpub, path) are made safe to open in a
// spreadsheet; see spreadsheetSafe. Derived keys, addresses and WIFs are hex or base58 and are
// written as they are.
func WriteCSV(filePath string, records []DerivedRecord) error {
	buf, _ := buildCSV(records)
	defer func() { clear(buf[:cap(buf)]) }()
	if err := fileutils.WriteToNewFile(filePath, buf, fileutils.PermissionOwnerRW); err != nil {
		return fmt.Errorf("failed to write output CSV: %w", err)
	}
	return nil
}

// buildCSV returns the CSV text in a buffer allocated once, and the size it was allocated with.
func buildCSV(records []DerivedRecord) ([]byte, int) {
	rows := make([][]string, 0, len(records)+1)
	rows = append(rows, OutputColumns)
	for _, rec := range records {
		rows = append(rows, []string{
			spreadsheetSafe(rec.Address),
			spreadsheetSafe(rec.Xpub),
			spreadsheetSafe(rec.Path),
			string(rec.Algorithm),
			string(rec.Curve),
			strconv.Itoa(rec.Flags),
			rec.PublicKey,
			rec.PrivateKey,
			rec.WIF,
		})
	}
	size := 0
	for _, row := range rows {
		for _, cell := range row {
			size += 2*len(cell) + 3 // worst case: every character a quote, plus quotes and a comma
		}
		size += 2
	}
	buf := make([]byte, 0, size)
	for _, row := range rows {
		buf = appendCSVRow(buf, row)
	}
	return buf, size
}

// appendCSVRow appends one CSV record, quoting fields as encoding/csv does (RFC 4180, LF line
// endings), without encoding/csv's own buffer, which would keep a copy of the keys.
func appendCSVRow(b []byte, row []string) []byte {
	for i, f := range row {
		if i > 0 {
			b = append(b, ',')
		}
		if !needsQuotes(f) {
			b = append(b, f...)
			continue
		}
		b = append(b, '"')
		for j := 0; j < len(f); j++ {
			if f[j] == '"' {
				b = append(b, '"')
			}
			b = append(b, f[j])
		}
		b = append(b, '"')
	}
	return append(b, '\n')
}

// needsQuotes matches encoding/csv's rule for its default comma.
func needsQuotes(f string) bool {
	if f == "" {
		return false
	}
	if f == `\.` || strings.ContainsAny(f, ",\"\r\n") {
		return true
	}
	r, _ := utf8.DecodeRuneInString(f)
	return unicode.IsSpace(r)
}

// spreadsheetSafe defuses a cell copied from the input CSV, which may not be trusted, so a
// spreadsheet shows it as text:
//   - a cell starting with a formula character (=, +, -, @, tab, carriage return, or a fullwidth
//     ＝ ＋ － ＠), or with any whitespace, gets a leading apostrophe;
//   - a semicolon, tab or line break inside the cell becomes a space, with the apostrophe too:
//     Excel in a locale whose list separator is ";" splits an unquoted line there, so a later part
//     of the cell would start a new cell, possibly a formula.
//
// No real address, xpub or path holds any of these characters, so valid values are unchanged.
func spreadsheetSafe(cell string) string {
	if cell == "" {
		return cell
	}
	// Spreadsheets that trim leading spaces on import would still see a formula behind them, and
	// some read the fullwidth forms as the ASCII characters.
	first, _ := utf8.DecodeRuneInString(strings.TrimLeftFunc(cell, unicode.IsSpace))
	risky := unicode.IsSpace([]rune(cell)[0]) || strings.ContainsRune("=+-@\t\r＝＋－＠", first)
	if strings.ContainsAny(cell, ";\t\r\n") {
		risky = true
		cell = strings.Map(func(r rune) rune {
			switch r {
			case ';', '\t', '\r', '\n':
				return ' '
			}
			return r
		}, cell)
	}
	if risky {
		return "'" + cell
	}
	return cell
}

// DeriveOutputPath generates the output file path from input path
// e.g., "input.csv" -> "input_recovered.csv"
func DeriveOutputPath(inputPath string) string {
	ext := filepath.Ext(inputPath)
	base := strings.TrimSuffix(inputPath, ext)
	return base + "_recovered" + ext
}
