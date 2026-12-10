// Copyright 2026, AltLayer
// For license information, see LICENSE.md.

package arbos

import (
	"github.com/ethereum/go-ethereum/common"
	"github.com/offchainlabs/nitro/crypto/leansphincsv2"
)

var leanSphincsV2Address = common.HexToAddress("0x010003")

const leanSphincsV2VerifyGas = uint64(24000)

type leanSphincsV2Verify struct{}

func (leanSphincsV2Verify) Name() string              { return "LEANSPHINCS_V2_VERIFY" }
func (leanSphincsV2Verify) RequiredGas([]byte) uint64 { return leanSphincsV2VerifyGas }

func (leanSphincsV2Verify) Run(input []byte) ([]byte, error) {
	out := make([]byte, 32)
	const messageEnd = leansphincsv2.PublicKeySize + leansphincsv2.MessageSize
	if len(input) == messageEnd+leansphincsv2.SignatureSize &&
		leansphincsv2.Verify(input[:leansphincsv2.PublicKeySize], input[leansphincsv2.PublicKeySize:messageEnd], input[messageEnd:]) {
		out[31] = 1
	}
	return out, nil
}
