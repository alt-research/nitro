// Copyright 2026, AltLayer
// For license information, see LICENSE.md.

package arbos

import (
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/vm"

	"github.com/offchainlabs/nitro/crypto/leansphincs"
)

// This is a private-template allocation, not an Ethereum precompile address.
var leanSphincsAddress = common.HexToAddress("0x010001")

const leanSphincsVerifyGas = uint64(13200)

type leanSphincsVerify struct{}

func (leanSphincsVerify) Name() string              { return "LEANSPHINCS_VERIFY" }
func (leanSphincsVerify) RequiredGas([]byte) uint64 { return leanSphincsVerifyGas }

func (leanSphincsVerify) Run(input []byte) ([]byte, error) {
	out := make([]byte, 32)
	const messageEnd = leansphincs.PublicKeySize + leansphincs.MessageSize
	if len(input) == messageEnd+leansphincs.SignatureSize &&
		leansphincs.Verify(input[:leansphincs.PublicKeySize], input[leansphincs.PublicKeySize:messageEnd], input[messageEnd:]) {
		out[31] = 1
	}
	return out, nil
}

// This map is private to the EVM. Mutating Geth's shared ArbOS maps
// would also affect chains that did not opt in.
func installPQVerifiers(evm *vm.EVM, sphincs, xmss, sphincsV2 bool) bool {
	rules := evm.ChainConfig().Rules(evm.Context.BlockNumber, evm.Context.Random != nil, evm.Context.Time, evm.Context.ArbOSVersion)
	contracts := vm.ActivePrecompiledContracts(rules)
	if contracts == nil {
		contracts = make(vm.PrecompiledContracts)
	}
	if sphincs {
		contracts[leanSphincsAddress] = leanSphincsVerify{}
	}
	if sphincsV2 {
		contracts[leanSphincsV2Address] = leanSphincsV2Verify{}
	}
	if xmss {
		contracts[leanXmssAddress] = leanXmssVerify{}
	}
	evm.SetPrecompiles(contracts)
	return rules.IsEIP2929
}
