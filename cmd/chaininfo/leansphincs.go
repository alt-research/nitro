// Copyright 2026, AltLayer
// For license information, see LICENSE.md.

package chaininfo

import (
	"encoding/json"

	"github.com/ethereum/go-ethereum/params"
)

// PQSchedule contains the optional genesis-selected verifier activations. An
// absent field disables that verifier. A zero timestamp enables it at genesis.
type PQSchedule struct {
	LeanSphincsTime   *uint64 `json:"altLayerLeanSphincsTime,omitempty"`
	LeanSphincsV2Time *uint64 `json:"altLayerLeanSphincsV2Time,omitempty"`
	LeanXmssTime      *uint64 `json:"altLayerLeanXmssTime,omitempty"`
}

func ReadPQSchedule(serialized []byte) (PQSchedule, error) {
	var schedule PQSchedule
	if len(serialized) == 0 {
		return schedule, nil
	}
	err := json.Unmarshal(serialized, &schedule)
	return schedule, err
}

// LeanSphincsTime returns the first template's activation field.
func LeanSphincsTime(serialized []byte) (*uint64, error) {
	schedule, err := ReadPQSchedule(serialized)
	return schedule.LeanSphincsTime, err
}

func (s PQSchedule) Configured() bool {
	return s.LeanSphincsTime != nil || s.LeanSphincsV2Time != nil || s.LeanXmssTime != nil
}

// MarshalInitConfig is retained for callers building leanSPHINCS-only chains.
func MarshalInitConfig(config *params.ChainConfig, activation *uint64) ([]byte, error) {
	return (PQSchedule{LeanSphincsTime: activation}).MarshalInitConfig(config)
}

// MarshalInitConfig preserves the exact historical encoding when the extensions
// are absent, including on L2-only nodes that synthesize their own init message.
func (s PQSchedule) MarshalInitConfig(config *params.ChainConfig) ([]byte, error) {
	if !s.Configured() {
		return json.Marshal(config)
	}
	type baseConfig params.ChainConfig
	return json.Marshal(struct {
		*baseConfig
		PQSchedule
	}{(*baseConfig)(config), s})
}

func (info ChainInfo) PQSchedule() PQSchedule {
	return PQSchedule{LeanSphincsTime: info.LeanSphincsTime, LeanXmssTime: info.LeanXmssTime, LeanSphincsV2Time: info.LeanSphincsV2Time}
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
	schedule, err := ReadPQSchedule(raw.Config)
	info.LeanSphincsTime, info.LeanXmssTime, info.LeanSphincsV2Time = schedule.LeanSphincsTime, schedule.LeanXmssTime, schedule.LeanSphincsV2Time
	return err
}

func (info ChainInfo) MarshalJSON() ([]byte, error) {
	type plain ChainInfo
	schedule := info.PQSchedule()
	if !schedule.Configured() || info.ChainConfig == nil {
		return json.Marshal(plain(info))
	}
	config, err := schedule.MarshalInitConfig(info.ChainConfig)
	if err != nil {
		return nil, err
	}
	return json.Marshal(struct {
		plain
		Config json.RawMessage `json:"chain-config"`
	}{plain(info), config})
}
