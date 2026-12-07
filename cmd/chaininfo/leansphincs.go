// Copyright 2026, AltLayer
// For license information, see LICENSE.md.

package chaininfo

import (
	"encoding/json"

	"github.com/ethereum/go-ethereum/params"
)

// LeanSphincsTime is the optional activation timestamp in an Orbit initialization
// message's serialized chain configuration. Zero activates at genesis.
func LeanSphincsTime(serialized []byte) (*uint64, error) {
	if len(serialized) == 0 {
		return nil, nil
	}
	var extension struct {
		Time *uint64 `json:"altLayerLeanSphincsTime"`
	}
	if err := json.Unmarshal(serialized, &extension); err != nil {
		return nil, err
	}
	return extension.Time, nil
}

// MarshalInitConfig preserves the exact historical encoding when the extension
// is absent, including on L2-only nodes that synthesize their own init message.
func MarshalInitConfig(config *params.ChainConfig, activation *uint64) ([]byte, error) {
	if activation == nil {
		return json.Marshal(config)
	}
	type baseConfig params.ChainConfig
	return json.Marshal(struct {
		*baseConfig
		Time uint64 `json:"altLayerLeanSphincsTime"`
	}{(*baseConfig)(config), *activation})
}

func (info *ChainInfo) UnmarshalJSON(data []byte) error {
	type plain ChainInfo
	if err := json.Unmarshal(data, (*plain)(info)); err != nil {
		return err
	}
	var raw struct {
		Config json.RawMessage `json:"chain-config"`
	}
	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}
	timestamp, err := LeanSphincsTime(raw.Config)
	info.LeanSphincsTime = timestamp
	return err
}

func (info ChainInfo) MarshalJSON() ([]byte, error) {
	type plain ChainInfo
	if info.LeanSphincsTime == nil || info.ChainConfig == nil {
		return json.Marshal(plain(info))
	}
	config, err := MarshalInitConfig(info.ChainConfig, info.LeanSphincsTime)
	if err != nil {
		return nil, err
	}
	return json.Marshal(struct {
		plain
		Config json.RawMessage `json:"chain-config"`
	}{plain(info), config})
}
