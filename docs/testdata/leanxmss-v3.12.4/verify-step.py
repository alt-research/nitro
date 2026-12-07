"""Check the archived leanXMSS steps using a disposable loopback Anvil EVM."""

import argparse
import json
from pathlib import Path
import subprocess
from time import sleep
from urllib.request import Request, urlopen

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("contracts", type=Path, help="Pinned Nitro OSP contract artifacts")
parser.add_argument("--port", type=int, default=19328)
args = parser.parse_args()
here = Path(__file__).resolve().parent
root = json.loads((here / "result.json").read_text())["moduleRoot"]


def rpc(method, *params):
    body = json.dumps(dict(jsonrpc="2.0", id=1, method=method, params=params)).encode()
    request = Request(f"http://127.0.0.1:{args.port}", body, {"Content-Type": "application/json"})
    with urlopen(request, timeout=20) as response:
        result = json.load(response)
    if "error" in result:
        raise ValueError(result["error"])
    return result["result"]


def deploy(component, account, arguments):
    artifact = next(args.contracts.rglob(component + ".json"))
    compiled = json.loads(artifact.read_text())
    assert not compiled["linkReferences"]
    data = compiled["bytecode"] + "".join(address[2:].zfill(64) for address in arguments)
    submitted = rpc("eth_sendTransaction", {"from": account, "data": data, "gas": hex(25_000_000)})
    for _ in range(150):
        receipt = rpc("eth_getTransactionReceipt", submitted)
        if receipt:
            assert receipt["status"] == "0x1", component
            return receipt["contractAddress"]
        sleep(0.1)
    raise TimeoutError(f"{component} deployment did not receive a receipt")


assert rpc("eth_chainId") == hex(31337) and "anvil" in rpc("web3_clientVersion").lower()
account = rpc("eth_accounts")[0]
zero = "0x" + "0" * 40
components = [
    deploy("OneStepProver0", account, []),
    deploy("OneStepProverMemory", account, []),
    deploy("OneStepProverMath", account, []),
    deploy("OneStepProverHostIo", account, [zero]),
]
entry = deploy("OneStepProofEntry", account, components)
for case in ("good", "bad"):
    proof = json.loads((here / (case + ".step.json")).read_text())
    calldata = subprocess.check_output(
        ["cast", "calldata", "proveOneStep((uint256,address,bytes32),uint256,bytes32,bytes)",
         f"(1,{zero},{root})", "5000000", "0x" + proof["before"], "0x" + proof["proof"]],
        text=True,
    ).strip()
    observed = rpc("eth_call", {"to": entry, "data": calldata}, "latest")
    assert observed == "0x" + proof["after"], (case, observed, proof["after"])
    print(f"{case}: {len(proof['proof']) // 2} bytes; verified after-state {observed}")
