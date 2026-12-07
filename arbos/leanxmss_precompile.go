// Copyright 2026, AltLayer
// For license information, see LICENSE.md.

package arbos

import (
	"github.com/ethereum/go-ethereum/common"
	"github.com/offchainlabs/nitro/crypto/leanxmss"
)

// This template allocation uses the two-layer (16 + 16) leanXMSS profile.
var leanXmssAddress = common.HexToAddress("0x010002")

const leanXmssVerifyGas = uint64(13200)

type leanXmssVerify struct{}

func (leanXmssVerify) Name() string              { return "LEANXMSS_VERIFY" }
func (leanXmssVerify) RequiredGas([]byte) uint64 { return leanXmssVerifyGas }

func (leanXmssVerify) Run(input []byte) ([]byte, error) {
	out := make([]byte, 32)
	const pubKeySize, msgSize, sigSize = 32, 32, 2404
	if len(input) != pubKeySize+msgSize+sigSize {
		return out, nil
	}
	key, err := leanxmss.PublicKeyFromBytes(input[:pubKeySize])
	if err != nil {
		return out, nil
	}
	sig, err := leanxmss.SignatureFromBytes(input[pubKeySize+msgSize:])
	if err == nil && leanxmss.Verify(key, sig.LeafIndex(), [msgSize]byte(input[pubKeySize:pubKeySize+msgSize]), sig) {
		out[31] = 1
	}
	return out, nil
}
