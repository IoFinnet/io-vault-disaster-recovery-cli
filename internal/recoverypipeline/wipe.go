// Copyright (C) 2021 io finnet group, inc.
// SPDX-License-Identifier: AGPL-3.0-or-later
// Full license text available in LICENSE file in repository root.

package recoverypipeline

import (
	"math/big"

	"github.com/IoFinnet/io-vault-disaster-recovery-cli/internal/dr"
	"github.com/IoFinnet/io-vault-disaster-recovery-cli/internal/secret"
	ecdsa_keygen "github.com/iofinnet/tss-lib/v3/tss/ecdsa/keygen"
	eddsa_keygen "github.com/iofinnet/tss-lib/v3/tss/schnorr/keygen"
)

// wipe and wipeInt clear secret buffers and integers. Tests swap them to see what was cleared.
var (
	wipe    = secret.Wipe
	wipeInt = secret.WipeInt
)

// SetWipeIntForTest routes the clearing of share values through f, which must clear its argument
// the way secret.WipeInt does, until the returned func is called. It lets the tests of the CLI and
// the browser UI check that they call Result.Wipe. Only tests may use it, and not in parallel.
func SetWipeIntForTest(f func(*big.Int)) (restore func()) {
	orig := wipeInt
	wipeInt = f
	return func() { wipeInt = orig }
}

// Wipe overwrites the secret parts of every share in the result: each share's Xi and, for legacy
// ECDSA save data, the signer's Paillier and range-proof secrets. Call it once the keys have been
// reconstructed, or when a listing pass is done with the result. The result must not be used
// for reconstruction afterwards. A nil result is a no-op.
func (r *Result) Wipe() {
	if r == nil {
		return
	}
	for _, pool := range r.SharesECDSA {
		for _, s := range pool {
			wipeECDSAShare(s)
		}
	}
	for _, pool := range r.SharesEdDSA {
		for _, s := range pool {
			wipeEdDSAShare(s)
		}
	}
}

func wipeECDSAShare(s *ecdsa_keygen.LocalPartySaveData) {
	if s == nil {
		return
	}
	for _, x := range []*big.Int{s.Xi, s.Alpha, s.Beta, s.P, s.Q} {
		wipeInt(x)
	}
	if sk := s.PaillierSK; sk != nil {
		wipeInt(sk.LambdaN)
		wipeInt(sk.PhiN)
	}
}

func wipeEdDSAShare(s *eddsa_keygen.LocalPartySaveData) {
	if s != nil {
		wipeInt(s.Xi)
	}
}

// wipeSaveData clears the shares in a slice of decoded save data, of either algorithm.
func wipeSaveData[T SaveData](shares []*T) {
	for _, s := range shares {
		switch v := any(s).(type) {
		case *ecdsa_keygen.LocalPartySaveData:
			wipeECDSAShare(v)
		case *eddsa_keygen.LocalPartySaveData:
			wipeEdDSAShare(v)
		}
	}
}

// wipeParsedDR clears the shares of a decrypted .dr file that was not added to a pool.
func wipeParsedDR(p *dr.Parsed) {
	if p == nil {
		return
	}
	if p.ECDSA != nil {
		for _, s := range p.ECDSA.Data {
			if s != nil {
				wipeInt(s.Xi)
			}
		}
	}
	if p.EdDSA != nil {
		for _, s := range p.EdDSA.Data {
			if s != nil {
				wipeInt(s.Xi)
			}
		}
	}
}

// decodedShares records every share Prepare decodes, so the ones it does not return (another
// reshare, a duplicate signer, JSON shares set aside, or everything when Prepare fails) are
// cleared before Prepare returns instead of waiting for the garbage collector.
type decodedShares struct {
	ecdsa map[*ecdsa_keygen.LocalPartySaveData]struct{}
	eddsa map[*eddsa_keygen.LocalPartySaveData]struct{}
}

func (d *decodedShares) add(ec []*ecdsa_keygen.LocalPartySaveData, ed []*eddsa_keygen.LocalPartySaveData) {
	if d.ecdsa == nil {
		d.ecdsa = make(map[*ecdsa_keygen.LocalPartySaveData]struct{})
		d.eddsa = make(map[*eddsa_keygen.LocalPartySaveData]struct{})
	}
	for _, s := range ec {
		d.ecdsa[s] = struct{}{}
	}
	for _, s := range ed {
		d.eddsa[s] = struct{}{}
	}
}

func (d *decodedShares) addChains(chains map[string]drReshareChain) {
	for _, chain := range chains {
		for _, entry := range chain {
			d.add(entry.ecdsa, entry.eddsa)
		}
	}
}

// wipeUnused clears every recorded share that res does not hold. With a nil res (Prepare failed)
// that is every recorded share.
func (d *decodedShares) wipeUnused(res *Result) {
	if res != nil {
		for _, pool := range res.SharesECDSA {
			for _, s := range pool {
				delete(d.ecdsa, s)
			}
		}
		for _, pool := range res.SharesEdDSA {
			for _, s := range pool {
				delete(d.eddsa, s)
			}
		}
	}
	for s := range d.ecdsa {
		wipeECDSAShare(s)
	}
	for s := range d.eddsa {
		wipeEdDSAShare(s)
	}
}
