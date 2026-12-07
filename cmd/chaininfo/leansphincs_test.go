// Copyright 2026, AltLayer
// For license information, see LICENSE.md.

package chaininfo

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestLeanSphincsInitConfig(t *testing.T) {
	cfg := ArbitrumDevTestChainConfig()
	legacy, err := json.Marshal(cfg)
	require.NoError(t, err)
	serialized, err := MarshalInitConfig(cfg, nil)
	require.NoError(t, err)
	require.Equal(t, legacy, serialized)
	for _, timestamp := range []uint64{0, 1700000000, ^uint64(0)} {
		raw, err := MarshalInitConfig(cfg, &timestamp)
		require.NoError(t, err)
		var config map[string]json.RawMessage
		require.NoError(t, json.Unmarshal(raw, &config))
		delete(config, "altLayerLeanSphincsTime")
		restored, err := json.Marshal(config)
		require.NoError(t, err)
		require.JSONEq(t, string(legacy), string(restored))
		info, err := findChainInfo(cfg.ChainID.Uint64(), "", []byte(`[{"chain-config":`+string(raw)+`}]`))
		require.NoError(t, err)
		require.Equal(t, &timestamp, info.LeanSphincsTime)
		encodedInfo, err := json.Marshal(info)
		require.NoError(t, err)
		var decoded ChainInfo
		require.NoError(t, json.Unmarshal(encodedInfo, &decoded))
		require.Equal(t, &timestamp, decoded.LeanSphincsTime)
		require.Equal(t, info.ChainConfig.ChainID, decoded.ChainConfig.ChainID)
	}
	for _, raw := range []string{`{"altLayerLeanSphincsTime":-1}`, `{"altLayerLeanSphincsTime":"0"}`, `{"altLayerLeanSphincsTime":1.5}`} {
		_, err := LeanSphincsTime([]byte(raw))
		require.Error(t, err)
	}
}

func TestPQInitIndependentSchedules(t *testing.T) {
	cfg := ArbitrumDevTestChainConfig()
	zero, later := uint64(0), uint64(1923456789)
	for _, s := range []PQSchedule{{}, {LeanXmssTime: &zero}, {LeanSphincsTime: &later}, {LeanSphincsTime: &zero, LeanXmssTime: &later}} {
		raw, err := s.MarshalInitConfig(cfg)
		require.NoError(t, err)
		got, err := ReadPQSchedule(raw)
		require.NoError(t, err)
		require.Equal(t, s, got)
		info, err := findChainInfo(cfg.ChainID.Uint64(), "", []byte(`[{"chain-config":`+string(raw)+`}]`))
		require.NoError(t, err)
		encoded, err := json.Marshal(info)
		require.NoError(t, err)
		var persisted ChainInfo
		require.NoError(t, json.Unmarshal(encoded, &persisted))
		require.Equal(t, s, persisted.PQSchedule())
	}
	for _, raw := range []string{`{"altLayerLeanXmssTime":-1}`, `{"altLayerLeanXmssTime":"0"}`, `{"altLayerLeanXmssTime":1.5}`} {
		_, err := ReadPQSchedule([]byte(raw))
		require.Error(t, err)
	}
}
