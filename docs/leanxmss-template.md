# leanXMSS verification for Orbit development chains

The existing template can independently enable a two-layer leanXMSS verifier for stateful keys. The Solidity caller supplies exactly **2,468 bytes** to research address `0x0000000000000000000000000000000000010002`: public key (32), message digest (32) and signature (2,404). The signature begins with a little-endian 32-bit leaf index and covers two height-16 XMSS trees, WOTS+C and Keccak-256. This is the [leanVM bindings-v0.19.2](https://github.com/leanEthereum/leanVM/tree/17cb5cc6bb9af2321cfff3a50ccbeaf612e0113b/crates/lean_xmss) profile. A single-tree encoding requires a separate profile and activation.

Set `"altLayerLeanXmssTime": 0` in the serialized chain config of an Orbit initialization message to activate at genesis, or use a later Unix timestamp. Omission or null disables it. The key is a sibling of `altLayerLeanSphincsTime` and either can be enabled on its own. The same local chain-info setup, proof-machine upgrade requirements and advanced RPC precompile override limitations as the [leanSPHINCS template](leansphincs-template.md) apply. The new schedule is immutable in its own ArbOS storage namespace, `altlayer/lean-xmss/activation/v1`. The address has ordinary account behavior before activation.

```solidity
(bool ok, bytes memory result) =
    address(0x010002).staticcall(abi.encodePacked(publicKey, digest, signature));
bool valid = ok && result.length == 32 && abi.decode(result, (bool));
```

At activation every call pays a fixed **13,200 gas** for verification. It returns an ABI boolean word for valid, invalid and malformed inputs; out-of-gas remains an execution error. The charge and address are explicit local protocol choices. The verifier checks the signature's embedded leaf index. Applications with an expected slot or leaf policy must validate that index separately. Each signer must durably allocate a unique leaf per signed message across retries, crashes and failover. Anyone may verify the same public signature more than once.

The Go implementation, licenses and 40 primary-source test vectors are in [crypto/leanxmss](../crypto/leanxmss/UPSTREAM.md). Run the full `go test ./gethhook` suite after the normal Nitro build dependencies are available; `go test -tags purego ./gethhook -run TestLeanXmss` separately exercises the portable Go fallback. The template provides contract verification. Sequencer-key migration, Safe ownership changes, signer state management and protocol aggregation are separate engineering work.

The [local execution and proof sample](testdata/leanxmss-v3.12.4/README.md) includes native receipts, full block witnesses and sampled on-EVM one-step checks.
