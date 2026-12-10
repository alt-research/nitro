package gethhook

import (
	"encoding/hex"
	"encoding/json"
	"math/big"
	"os"
	"testing"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core"
	"github.com/ethereum/go-ethereum/core/vm"
	"github.com/offchainlabs/nitro/cmd/chaininfo"
	"github.com/stretchr/testify/require"
)

func TestLeanSphincsV2EVM(t *testing.T) {
	data, err := os.ReadFile("../crypto/leansphincsv2/testdata/python_known_answer.json")
	require.NoError(t, err)
	var kat struct{ PK, Msg, Sig string }
	require.NoError(t, json.Unmarshal(data, &kat))
	wire, err := hex.DecodeString(kat.PK + kat.Msg + kat.Sig)
	require.NoError(t, err)
	timestamp := uint64(100)
	cfg, db := pqTestChainWithSchedule(t, chaininfo.PQSchedule{LeanSphincsV2Time: &timestamp})
	addr := common.HexToAddress("0x010003")
	for _, now := range []uint64{99, 100, 101, 99} {
		ctx := vm.BlockContext{BlockNumber: big.NewInt(1), Random: &common.Hash{}, Time: now, ArbOSVersion: cfg.ArbitrumChainParams.InitialArbOSVersion}
		evm := vm.NewEVM(ctx, db, cfg, vm.Config{})
		core.ReadyEVMForL2(evm, &core.Message{})
		out, budget, _, err := evm.StaticCall(common.Address{}, addr, wire, vm.NewGasBudget(24000, 0))
		require.NoError(t, err)
		if now < timestamp {
			require.Empty(t, out)
			require.Equal(t, uint64(24000), budget.RegularGas)
		} else {
			require.Equal(t, common.LeftPadBytes([]byte{1}, 32), out)
			require.Zero(t, budget.RegularGas)
			corrupted := append([]byte{}, wire...)
			corrupted[36] ^= 1
			out, _, _, err = evm.StaticCall(common.Address{}, addr, corrupted, vm.NewGasBudget(24000, 0))
			require.NoError(t, err)
			require.Equal(t, make([]byte, 32), out)
		}
	}
}
