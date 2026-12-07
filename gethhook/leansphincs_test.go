// Copyright 2026, AltLayer
// For license information, see LICENSE.md.

package gethhook

import (
	"bytes"
	"encoding/hex"
	"math/big"
	"os"
	"strings"
	"testing"

	"github.com/ethereum/go-ethereum/arbitrum/multigas"
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core"
	"github.com/ethereum/go-ethereum/core/state"
	"github.com/ethereum/go-ethereum/core/tracing"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/core/vm"
	"github.com/ethereum/go-ethereum/params"
	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"

	"github.com/offchainlabs/nitro/arbos/arbosState"
	"github.com/offchainlabs/nitro/arbos/arbostypes"
	"github.com/offchainlabs/nitro/arbos/burn"
	"github.com/offchainlabs/nitro/cmd/chaininfo"
)

func leanSphincsFixture(t *testing.T) []byte {
	t.Helper()
	data, err := os.ReadFile("../crypto/leansphincs/testdata/ethlib/verify/verify_valid_known_answer/data.yaml")
	require.NoError(t, err)
	var fixture struct {
		Input struct {
			PublicKey string `yaml:"public_key"`
			Message   string `yaml:"message"`
			Signature string `yaml:"signature"`
		} `yaml:"input"`
	}
	require.NoError(t, yaml.Unmarshal(data, &fixture))
	var input []byte
	for _, s := range []string{fixture.Input.PublicKey, fixture.Input.Message, fixture.Input.Signature} {
		value, err := hex.DecodeString(strings.TrimPrefix(s, "0x"))
		require.NoError(t, err)
		input = append(input, value...)
	}
	require.Len(t, input, 7804)
	return input
}

func pqTestChain(t *testing.T, activation *uint64) (*params.ChainConfig, *state.StateDB) {
	t.Helper()
	return pqTestChainWithSchedule(t, chaininfo.PQSchedule{LeanSphincsTime: activation})
}

func pqTestChainWithSchedule(t *testing.T, schedule chaininfo.PQSchedule) (*params.ChainConfig, *state.StateDB) {
	t.Helper()
	config := chaininfo.ArbitrumDevTestChainConfig()
	config.ArbitrumChainParams.AllowDebugPrecompiles = false
	serialized, err := schedule.MarshalInitConfig(config)
	require.NoError(t, err)
	db, err := state.New(types.EmptyRootHash, state.NewDatabaseForTesting())
	require.NoError(t, err)
	message := *arbostypes.TestInitMessage
	message.SerializedChainConfig = serialized
	_, err = arbosState.InitializeArbosState(db, burn.NewSystemBurner(nil, false), config, nil, &message)
	require.NoError(t, err)
	return config, db
}

func TestLeanSphincsOrbitActivation(t *testing.T) {
	input := leanSphincsFixture(t)
	address := common.HexToAddress("0x010001")
	caller := common.HexToAddress("0x7000")
	other := common.HexToAddress("0x8000")
	zero, activation := uint64(0), uint64(101)
	for _, test := range []struct {
		name   string
		start  *uint64
		now    uint64
		active bool
	}{{"absent", nil, 102, false}, {"before", &activation, 100, false}, {"at", &activation, 101, true}, {"after", &activation, 102, true}, {"fromGenesis", &zero, 0, true}} {
		t.Run(test.name, func(t *testing.T) {
			cfg, db := pqTestChain(t, test.start)
			// If inactive, the same address must still execute ordinary account code.
			db.SetCode(address, common.FromHex("0x602a60005260206000f3"), tracing.CodeChangeUnspecified)
			ctx := vm.BlockContext{BlockNumber: big.NewInt(1), Random: &common.Hash{}, Time: test.now, ArbOSVersion: cfg.ArbitrumChainParams.InitialArbOSVersion}
			evm := vm.NewEVM(ctx, db, cfg, vm.Config{})
			core.ReadyEVMForL2(evm, &core.Message{From: caller, To: &other})
			require.Same(t, db, evm.StateDB)
			rules := cfg.Rules(ctx.BlockNumber, true, ctx.Time, ctx.ArbOSVersion)
			db.Prepare(rules, caller, common.Address{}, &other, vm.ActivePrecompiles(rules), nil)
			budget := uint64(100000)
			_, err := evm.ProcessingHook.RevertedTxHook(&budget, multigas.ZeroGas())
			require.NoError(t, err)
			require.Equal(t, test.active, db.AddressInAccessList(address))
			out, left, _, err := evm.StaticCall(caller, address, input, vm.NewGasBudget(13200, 0))
			require.NoError(t, err)
			if !test.active {
				require.Equal(t, common.LeftPadBytes([]byte{42}, 32), out)
				return
			}
			require.Zero(t, left.RegularGas)
			require.Equal(t, common.LeftPadBytes([]byte{1}, 32), out)
			bad := bytes.Clone(input)
			bad[32] ^= 1
			for _, invalid := range [][]byte{bad, input[:7803], append(bytes.Clone(input), 0), nil} {
				out, left, _, err = evm.StaticCall(caller, address, invalid, vm.NewGasBudget(13200, 0))
				require.NoError(t, err)
				require.Zero(t, left.RegularGas)
				require.Equal(t, make([]byte, 32), out)
			}
			_, _, _, err = evm.StaticCall(caller, address, input, vm.NewGasBudget(13199, 0))
			require.ErrorIs(t, err, vm.ErrOutOfGas)
			_, global := vm.ActivePrecompiledContracts(rules)[address]
			require.False(t, global)
		})
	}
}
