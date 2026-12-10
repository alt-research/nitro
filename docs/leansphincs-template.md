# leanSPHINCS verification for Orbit development chains

This branch adds an optional callable verifier to an Orbit chain created with this template. It imports the Go cryptography package directly from [go-ethereum PR #36137](https://github.com/ethereum/go-ethereum/pull/36137), pinned at [937a8408](https://github.com/ethereum/go-ethereum/tree/937a84088dc0c7e6e630a47a65e1b0898107e25f/crypto/leansphincs). The library and its upstream test vectors are in `crypto/leansphincs` (Git tree `ea32f9f3d62781834d3445808c8d036f6f952b8d`). Its LGPL license is in `crypto/GETH-COPYING.LESSER`. This release uses the existing OffchainLabs Geth gitlink. [Geth PR #36267](https://github.com/ethereum/go-ethereum/pull/36267) uses the same crypto tree for a separate PROOF-frame experiment.

## Configuration

Add a top-level integer field to the **serialized L2 chain config in the Orbit initialization message**:

```json
"altLayerLeanSphincsTime": 0
```

An omitted or null field disables the feature. Zero means active at genesis. A positive Unix timestamp activates it when an L2 block's timestamp first reaches the value. The choice is stored in ArbOS state during genesis; later serialized chain-config updates do not reschedule it. Existing chains require a separately specified state migration to enable it. The address must be reserved when selecting this option on a new chain. Before activation it retains ordinary EVM account behavior, including execution of any code present there.

For standalone development, start from Nitro's bundled `arb-dev-test` profile. This example uses a fresh datadir and a private test chain ID:

```bash
chain_info=$(jq -c '[.[] | select(.["chain-name"] == "arb-dev-test")
  | .["chain-name"] = "pq-template"
  | .["chain-config"].chainId = 7031204
  | .["chain-config"].arbitrum.AllowDebugPrecompiles = false
  | .["chain-config"].altLayerLeanSphincsTime = 0]' cmd/chaininfo/arbitrum_chain_info.json)
nitro --dev --chain.id 7031204 --chain.info-json "$chain_info" --persistent.chain "$(mktemp -d)"
```

The normal node, native replay and proof guest must all implement the same rules for this chain. Rebuild and configure a matching WAVM machine root before validating activated blocks. Other networks use their own machine roots. The standalone no-L1 path synthesizes the same opted-in configuration in its fake initialization message.

## Contract interface

The experimental address is `0x0000000000000000000000000000000000010001`. Supply exactly 7,804 raw bytes: **public key (32) || message digest (32) || signature (7,740)**, with no selector, ABI offsets or padding. CALL and STATICCALL return a 32-byte ABI boolean. Invalid signatures and malformed lengths return zero. The verification charge is 13,200 gas for valid and invalid inputs, with out-of-gas on insufficient gas. Account access follows the active chain rules. Existing APIs for transactions, wallets and validator keys are unchanged by this verifier.

```solidity
(bool success, bytes memory output) =
    address(0x010001).staticcall(abi.encodePacked(publicKey, digest, signature));
bool valid = success && output.length == 32 && abi.decode(output, (bool));
```

Callers should bind the digest to their chain, intended action, account and nonce. The address and gas are a template configuration, subject to independent specification and benchmarking.

## RPC scope

Normal contract calls, gas estimation and block execution use the same activation choice. On an activated template chain, the pinned Geth RPC implementation supplies its own precompile map for advanced debugging overrides. It exposes only a setter for that EVM-local map. An RPC override that replaces or moves a precompile (including `movePrecompileToAddress`) is therefore unsupported for this template and may execute the canonical precompile instead. Balance and storage overrides for ordinary accounts are separate from the precompile map. A future geth integration should merge the extra address before applying caller-supplied precompile overrides.

This comparison moves the identity precompile in a single simulation. It ordinarily echoes `0x1122`. At an active block on this branch, the moved destination can return empty data because the canonical map is restored. Use an empty destination on the test chain.

```bash
cast rpc --rpc-url "$LOCAL_RPC" eth_call \
  '{"to":"0x000000000000000000000000000000000000ff01","data":"0x1122"}' latest \
  '{"0x0000000000000000000000000000000000000004":{"movePrecompileToAddress":"0x000000000000000000000000000000000000ff01"}}'
```

## Tests

After building Nitro's normal Go test dependencies:

```bash
go test ./crypto/leansphincs ./cmd/chaininfo ./arbos/arbosState ./arbos ./gethhook
```

The tests cover the upstream key/signature vectors, exact and insufficient gas, wrong input lengths, the before/at/after timestamp boundary, an unconfigured EVM with ordinary bytecode at the same address, and warm access after transaction preparation.

The [leanXMSS verifier](leanxmss-template.md) uses a distinct address and a separate genesis activation field.


## leanSPHINCS with 18-byte hashes

Set `altLayerLeanSphincsV2Time` in the custom chain’s genesis configuration. ArbOS records this schedule in the initialization message. Use a new chain or a separately specified migration, and rebuild the matching replay machine.

The new verifier uses address `0x0000000000000000000000000000000000010003`.
Input is exactly `public_key[36] || message[36] || signature[5646]`.
A successful verification returns an ABI word of one. Invalid inputs return zero.
The execution charge is 24,000 gas for this experimental template, including malformed inputs.
The schedule is disabled when unspecified. The original verifier at `0x010001` retains
its 32/32/7,740-byte interface and separate activation. Use a new key and signing
implementation for the 18-byte hash profile. The new encoding is incompatible with the old one.

The Go implementation follows [Geth #36137 at 69b0f1d1](https://github.com/ethereum/go-ethereum/tree/69b0f1d1b978c552c3a64a6609ad9ec75e36e00e/crypto/leansphincs).
The Rust verifier follows [the same upstream reference at 164608f](https://github.com/ethereum/lean-sphincs/blob/164608fbb6652e77625b1d024ab85a8c738d808e/evm/sphincs.py).
The gas and address are local template choices. Ethereum’s frame transaction ABI is separate.
