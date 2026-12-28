// Copyright (C) 2021 io finnet group, inc.
// SPDX-License-Identifier: AGPL-3.0-or-later
// Full license text available in LICENSE file in repository root.

package hd

import (
	"io"
	"strings"
	"testing"

	"github.com/IoFinnet/io-vault-disaster-recovery-cli/internal/limits"
	"github.com/stretchr/testify/require"
)

const csvHeader = "address,xpub,path,algorithm,curve,flags\n"
const csvRow = "addr,xpub,m/0,ECDSA,secp256k1,0\n"

func TestParseCSVReader_RefusesTooManyRows(t *testing.T) {
	csv := csvHeader + strings.Repeat(csvRow, limits.MaxCSVRows+1)
	_, err := ParseCSVReader(strings.NewReader(csv))
	require.ErrorIs(t, err, limits.ErrExceeded)
	require.Contains(t, err.Error(), "rows")

	records, err := ParseCSVReader(strings.NewReader(csvHeader + strings.Repeat(csvRow, 3)))
	require.NoError(t, err)
	require.Len(t, records, 3)
}

// endless is a reader that never ends: one address cell that grows forever.
type endless struct{}

func (endless) Read(p []byte) (int, error) {
	for i := range p {
		p[i] = 'a'
	}
	return len(p), nil
}

func TestParseCSVReader_RefusesHugeFile(t *testing.T) {
	r := io.MultiReader(strings.NewReader(csvHeader), endless{})
	_, err := ParseCSVReader(r)
	require.ErrorIs(t, err, limits.ErrExceeded)
	require.Contains(t, err.Error(), "64 MiB")
}

func TestParseDerivationPath_RefusesDeepPath(t *testing.T) {
	_, err := ParseDerivationPath("m" + strings.Repeat("/0", limits.MaxDerivationPathDepth+1))
	require.ErrorIs(t, err, limits.ErrExceeded)
	require.ErrorIs(t, err, ErrInvalidDerivationPath)

	indexes, err := ParseDerivationPath("m" + strings.Repeat("/1", limits.MaxDerivationPathDepth))
	require.NoError(t, err)
	require.Len(t, indexes, limits.MaxDerivationPathDepth)
}
