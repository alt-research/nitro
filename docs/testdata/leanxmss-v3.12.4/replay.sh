#!/usr/bin/env bash
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
: "${NITRO_JIT:?set to the v3.12.4 JIT}"
: "${NITRO_PROVER:?set to the v3.12.4 prover}"
: "${XMSS_REPLAY:?point to this feature's built cmd/replay WASM}"
: "${XMSS_MACHINE:?point to the matching canonical machine.v2.wavm.br}"
for name in good bad; do
  "$NITRO_JIT" --debug --require-success --binary "$XMSS_REPLAY" json --inputs "$here/$name.input.json"
  "$NITRO_PROVER" "$XMSS_MACHINE" --json-inputs "$here/$name.input.json" --require-success --proving-start 5000000 --proving-interval 2000000000
  "$NITRO_PROVER" "$XMSS_MACHINE" --json-inputs "$here/$name.input.json" --require-success --count-steps
done
