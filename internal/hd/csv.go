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

// WriteCSV writes derived records to the output CSV file.
// The file contains private keys, so it is created 0600 (owner read/write only)
// rather than via os.Create, whose 0666-before-umask default can leave it
// group/world-readable. An existing file is never overwritten.
func WriteCSV(filePath string, records []DerivedRecord) (err error) {
	file, err := os.OpenFile(filePath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return fmt.Errorf("failed to create output CSV: %w", err)
	}
	defer func() {
		if closeErr := file.Close(); err == nil && closeErr != nil {
			err = fmt.Errorf("failed to close output CSV: %w", closeErr)
		}
		if err != nil {
			os.Remove(filePath)
		}
	}()

	writer := csv.NewWriter(file)

	// Write header
	if err := writer.Write(OutputColumns); err != nil {
		return fmt.Errorf("failed to write CSV header: %w", err)
	}

	// Write records
	for _, rec := range records {
		row := []string{
			rec.Address,
			rec.Xpub,
			rec.Path,
			string(rec.Algorithm),
			string(rec.Curve),
			strconv.Itoa(rec.Flags),
			rec.PublicKey,
			rec.PrivateKey,
			rec.WIF,
		}
		if err := writer.Write(row); err != nil {
			return fmt.Errorf("failed to write CSV row: %w", err)
		}
	}

	writer.Flush()
	if err := writer.Error(); err != nil {
		return fmt.Errorf("failed to flush output CSV: %w", err)
	}

	return nil
}

// DeriveOutputPath generates the output file path from input path
// e.g., "input.csv" -> "input_recovered.csv"
func DeriveOutputPath(inputPath string) string {
	ext := filepath.Ext(inputPath)
	base := strings.TrimSuffix(inputPath, ext)
	return base + "_recovered" + ext
}
