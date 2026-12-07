// Copyright 2026, AltLayer
// For license information, see LICENSE.md.

package gethhook

import (
	"bytes"
	"math/big"
	"os"
	"path/filepath"
	"testing"

	"github.com/ethereum/go-ethereum/arbitrum/multigas"
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/common/hexutil"
	"github.com/ethereum/go-ethereum/core"
	"github.com/ethereum/go-ethereum/core/tracing"
	"github.com/ethereum/go-ethereum/core/vm"
	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"

	"github.com/offchainlabs/nitro/cmd/chaininfo"
)

func readXmssVerificationCase(t *testing.T, path string) ([]byte, *bool) {
	t.Helper()
	data, err := os.ReadFile(path)
	require.NoError(t, err)
	var vector struct {
		Input struct {
			PublicKey string `yaml:"public_key"`
			Message   string `yaml:"message"`
			Signature string `yaml:"signature"`
		} `yaml:"input"`
		Output *bool `yaml:"output"`
	}
	require.NoError(t, yaml.Unmarshal(data, &vector))
	var encoded []byte
	for _, field := range []string{vector.Input.PublicKey, vector.Input.Message, vector.Input.Signature} {
		b, err := hexutil.Decode(field)
		require.NoError(t, err)
		encoded = append(encoded, b...)
	}
	return encoded, vector.Output
}

const xmssVectorDir = "../crypto/leanxmss/testdata/ethlib/verify"

func TestLeanXmssEthLibEVM(t *testing.T) {
	activation := uint64(0)
	cfg, db := pqTestChainWithSchedule(t, chaininfo.PQSchedule{LeanXmssTime: &activation})
	ctx := vm.BlockContext{BlockNumber: big.NewInt(1), Random: &common.Hash{}, Time: 1, ArbOSVersion: cfg.ArbitrumChainParams.InitialArbOSVersion}
	evm := vm.NewEVM(ctx, db, cfg, vm.Config{})
	core.ReadyEVMForL2(evm, &core.Message{})
	addr := common.HexToAddress("0x010002")
	files, err := filepath.Glob(filepath.Join(xmssVectorDir, "*", "data.yaml"))
	require.NoError(t, err)
	require.Len(t, files, 40)
	valid, invalid, malformed := 0, 0, 0
	for _, file := range files {
		t.Run(filepath.Base(filepath.Dir(file)), func(t *testing.T) {
			input, expected := readXmssVerificationCase(t, file)
			want := make([]byte, 32)
			switch {
			case expected == nil:
				malformed++
			case *expected:
				want[31] = 1
				valid++
			default:
				invalid++
			}
			output, budget, _, err := evm.StaticCall(common.Address{}, addr, input, vm.NewGasBudget(13200, 0))
			require.NoError(t, err)
			require.Zero(t, budget.RegularGas)
			require.Equal(t, want, output)
			_, _, _, err = evm.StaticCall(common.Address{}, addr, input, vm.NewGasBudget(13199, 0))
			require.ErrorIs(t, err, vm.ErrOutOfGas)
		})
	}
	require.Equal(t, [3]int{4, 32, 4}, [3]int{valid, invalid, malformed})
}

func TestLeanXmssIndependentActivation(t *testing.T) {
	start, zero := uint64(101), uint64(0)
	sphincsAddr, xmssAddr := common.HexToAddress("0x010001"), common.HexToAddress("0x010002")
	input, opt := readXmssVerificationCase(t, filepath.Join(xmssVectorDir, "verify_valid_known_answer", "data.yaml"))
	require.NotNil(t, opt)
	require.True(t, *opt)
	require.Len(t, input, 2468)
	for _, tc := range []struct {
		name          string
		sphincs, xmss *uint64
		now           uint64
		wantS, wantX  bool
	}{
		{"absent", nil, nil, 102, false, false}, {"before", nil, &start, 100, false, false}, {"at", nil, &start, 101, false, true},
		{"after", nil, &start, 102, false, true}, {"only-sphincs", &start, nil, 101, true, false}, {"both", &start, &start, 101, true, true},
		{"only-sphincs-active", &zero, &start, 100, true, false},
		{"only-xmss-active", &start, &zero, 100, false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg, db := pqTestChainWithSchedule(t, chaininfo.PQSchedule{LeanSphincsTime: tc.sphincs, LeanXmssTime: tc.xmss})
			sentinel := common.FromHex("0x602a60005260206000f3")
			for _, a := range []common.Address{sphincsAddr, xmssAddr} {
				db.SetCode(a, sentinel, tracing.CodeChangeUnspecified)
			}
			ctx := vm.BlockContext{BlockNumber: big.NewInt(1), Random: &common.Hash{}, Time: tc.now, ArbOSVersion: cfg.ArbitrumChainParams.InitialArbOSVersion}
			rules := cfg.Rules(ctx.BlockNumber, true, ctx.Time, ctx.ArbOSVersion)
			evm := vm.NewEVM(ctx, db, cfg, vm.Config{})
			other := common.HexToAddress("0x8888")
			core.ReadyEVMForL2(evm, &core.Message{To: &other})
			require.Same(t, db, evm.StateDB)
			db.Prepare(rules, common.Address{}, common.Address{}, &other, vm.ActivePrecompiles(rules), nil)
			gas := uint64(100000)
			_, err := evm.ProcessingHook.RevertedTxHook(&gas, multigas.ZeroGas())
			require.NoError(t, err)
			for _, a := range []struct {
				addr   common.Address
				active bool
				data   []byte
			}{{sphincsAddr, tc.wantS, leanSphincsFixture(t)}, {xmssAddr, tc.wantX, input}} {
				require.Equal(t, a.active, db.AddressInAccessList(a.addr))
				out, _, _, err := evm.StaticCall(common.Address{}, a.addr, a.data, vm.NewGasBudget(13200, 0))
				require.NoError(t, err)
				want := byte(42)
				if a.active {
					want = 1
				}
				require.Equal(t, common.LeftPadBytes([]byte{want}, 32), out)
				if a.active {
					for _, bad := range [][]byte{nil, a.data[:len(a.data)-1], append(bytes.Clone(a.data), 0)} {
						out, b, _, err := evm.StaticCall(common.Address{}, a.addr, bad, vm.NewGasBudget(13200, 0))
						require.NoError(t, err)
						require.Zero(t, b.RegularGas)
						require.Equal(t, make([]byte, 32), out)
					}
				}
				_, global := vm.ActivePrecompiledContracts(rules)[a.addr]
				require.False(t, global)
			}
		})
	}
}
