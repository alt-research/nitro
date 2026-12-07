# leanXMSS Orbit execution and proof sample

The baseline is Nitro v3.12.4 (`960ca0aa`) with this template's verifier changes. A standalone release-branch node ran with chain ID 412346, no L1 reader, AnyTrust disabled and `AllowDebugPrecompiles=false`. Only `altLayerLeanXmssTime=0` was set. A local probe forwarded raw input to `0x010002` using STATICCALL and persisted the returned ABI boolean to storage. Both outer ECDSA test transactions were mined with successful receipts.

| Observation | Valid message | Altered message |
| --- | ---: | ---: |
| XMSS signature / precompile input / signed outer tx (bytes) | 2,404 / 2,468 / 2,577 | 2,404 / 2,468 / 2,577 |
| Gas inside the traced STATICCALL | 13,200 | 13,200 |
| Receipt gasUsed | 20,744,305 | 20,722,405 |
| Included gasUsedForL1 | 20,648,000 | 20,648,000 |
| Stored bool | 1 | 0 |
| Full canonical WAVM execution steps | 999,630,764 | 994,966,675 |

The inputs use the EthLib `verify_valid_known_answer` vector at `c4474ed4`. The negative flips byte 32 of the wire with XOR 1; the public key and signature are identical. SHA-256 of valid input is `62d9f3754f5b6a81715519798ff449a087a0716476b126fd6b9f6f6e84e3df2a`; the negative is `6d63a0fa2f25c4384a9baf196ffcf93e92e4c5f6d56c61b015df1af41f62983f`. Block #2's hash is `0x5fa05d16bcffa9c47c5f3877ae35ebb2267123a61158402f46aec6f24463d8f4`, block #3's is `0x6f290a926bf6cfd421d7d84ae1e089116ebbac5f3e115029f1ca44303218ea0a`. Receipt gas includes the developer node's local parent-chain data-price model and the surrounding transaction (including two different storage transitions). No parent-chain batch was posted and no monetary L1 fee was measured.

The two `*.input.json` witnesses contain preimages from the native chain-tip recorder (hash-scheme state), the referenced bytecode and preceding native headers. Each raw signed transaction and its recorded block metadata were encoded into a synthetic single-message sequencer batch for replay (2,627 bytes, including the sequencer header). Both complete feature JIT and canonical WAVM guest runs matched the original expected global state, including the block hash. The canonical research module root was `0xa9d224817da4f6a1c6218441e57f7e8bbf7447932c0106ff83c9f73a88fea6a5`. This is an as-built identifier. Local unstripped builds can differ with toolchain, paths and build metadata.

Use `replay.sh` with your matching feature guest and canonical machine. The test used Go 1.25.7 on linux/amd64 to build the feature's `GOOS=wasip1 GOARCH=wasm go build ./cmd/replay` and the v3.12.4 compatible WASM helper libraries in the order used by the Nitro Makefile, including user_host for that node release. Rebuild a new machine for an activated chain and use the module root from that build. Four archived blocks from chains with only leanSPHINCS active or no PQ verifier also replayed successfully under the combined JIT.

A local Anvil chain 31337 ran the release's OneStepProofEntry plus all four prover contracts. For each block the canonical machine generated a 3,472-byte proof for step 5,000,000 and the contract returned the expected after-hash (see `verified.log`). `python3 verify-step.py <official-osp-artifact-directory> --port <local-anvil-port>` reruns these checks with Foundry cast on PATH and sufficient block gas. These are sampled statements from whole-block replays, not a live interactive BoLD dispute. Execution steps in the table cover the whole replay from startup, including ArbOS and wrapper execution; they are not microbenchmarks of the verifier.
