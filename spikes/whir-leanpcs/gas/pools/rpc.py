"""Small JSON-RPC helper used by the scripts in this directory (Python 3.10+, standard library only).

Public endpoints that need no key. The first one that answers without an error is used;
on an error or a rate limit the next one is tried. Nothing but the JSON-RPC request is sent.
"""
import json
import sys
import time
from concurrent.futures import ThreadPoolExecutor
import urllib.error
import urllib.request

# Archive state: the Tenderly public gateway, blastapi, flashbots, nodies. Anvil forks from these.
# Archive state and debug_traceTransaction (callTracer, prestateTracer): drpc, kept for the
# two traces of each mined transaction because its public tier throttles quickly.
# Recent state and logs only: publicnode, 1rpc.
ARCHIVE = ["https://gateway.tenderly.co/public/mainnet", "https://eth-mainnet.public.blastapi.io",
           "https://rpc.flashbots.net", "https://eth-pokt.nodies.app"]
ANY = ["https://ethereum-rpc.publicnode.com", "https://eth.drpc.org", "https://1rpc.io/eth",
       "https://rpc.mevblocker.io"]
TRACE = ["https://eth.drpc.org"]
HEADERS = {"Content-Type": "application/json", "User-Agent": "gas-measurement-script"}


class RpcError(RuntimeError):
    pass


def call_one(url, method, params, timeout=60):
    body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}).encode()
    req = urllib.request.Request(url, body, HEADERS)
    with urllib.request.urlopen(req, timeout=timeout) as r:
        out = json.load(r)
    if "error" in out:
        raise RpcError(f"{url} {method}: {out['error']}")
    return out["result"]


def call(method, params, urls=ANY, tries=4, timeout=60):
    last = None
    for attempt in range(tries):
        for url in urls:
            try:
                return call_one(url, method, params, timeout)
            except (RpcError, urllib.error.URLError, TimeoutError, json.JSONDecodeError,
                    ConnectionError, OSError) as e:
                last = e
        time.sleep(1.5 * (attempt + 1))
    raise RpcError(f"{method} failed on every endpoint: {last}")


def local(url, method, *params, timeout=300):
    return call_one(url, method, list(params), timeout)


def many(method, param_list, urls=ANY, workers=6, label=""):
    """Run the same method for a list of parameter lists, a few at a time, in input order."""
    done = [0]

    def one(params):
        out = call(method, params, urls)
        done[0] += 1
        if label and done[0] % 50 == 0:
            print(f"  {label}: {done[0]}/{len(param_list)}", file=sys.stderr, flush=True)
        return out

    with ThreadPoolExecutor(workers) as pool:
        return list(pool.map(one, param_list))
