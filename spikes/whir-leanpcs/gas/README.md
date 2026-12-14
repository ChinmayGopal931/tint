# Reproducing the gas comparison

The [forum draft](../../../docs/ethresearch-post-draft.md) and [technical report](../../../docs/whir-leanpcs-spike.md) compare a valid local Groth16 transfer with a model of proposed frame transactions. The model does not execute leanPCS transactions or implement zero knowledge.

## Check the tables using Python 3.10 or newer

Run these commands in this directory. The calculations use the standard library.

```sh
python3 -B ../comparison/summarize.py | diff -u ../comparison/results.json -
python3 -B model.py | diff -u estimates.json -
```

The first check rebuilds the earlier reduction data. The second uses those data and [12 receipt summaries](receipts.jsonl). It checks the seeds, the success flags, the proof calls, their children, the ciphertext lengths and the transaction sizes. The summary is a record of the experiment. Verifying the proofs themselves requires rerunning the Rust test.

## Repeat the local Groth16 measurements

Use a separate checkout of [Tint at df22f29d](https://github.com/ChinmayGopal931/tint/tree/df22f29df014eb61a83634a23de1dc9b3ad78c66) and a working local Rust, Foundry and Just installation. Build the Solidity artifacts in that checkout with the repository’s [build instructions](https://github.com/ChinmayGopal931/tint/blob/df22f29df014eb61a83634a23de1dc9b3ad78c66/justfile). In the commands below, TINT points to that checkout and GAS to this directory. Skip the build if the matching artifacts already exist.

```sh
GAS="$PWD"
TINT=/path/to/tint-checkout
(
  cd "$TINT"
  just build-solidity
  cd packages/contracts
  forge soldeer install
  forge build
)
bash "$GAS/repeat.sh" "$TINT" > "$GAS/new-run.jsonl"
diff -u "$GAS/receipts.jsonl" "$GAS/new-run.jsonl"
```

[repeat.sh](repeat.sh) creates a temporary copy of the Rust workspace at the pinned revision, copies the Solidity artifacts, applies [a test-only patch](tint.patch) there and runs six isolated local tests. It uses Anvil with Prague rules and step tracing. No network wallet, live RPC or real tokens are involved. The Anvil instance belongs to the test. The fixed setup seed is strictly for local tests.

I used Rust 1.99.1, Anvil 1.3.1-nightly at d24e733a and Solidity 0.8.33+commit.64118f21 targeting Prague. The SHA-256 digests below cover the decoded creation bytecode in the four Foundry artifacts used in this run.

| Artifact | SHA-256 |
|---|---|
| Tint | `03d16c1ebb3915712010bea5750c744f2432947881ea93eaae59cdaae9db3117` |
| TintVerifier | `63ebd468ea33909cd890fad0e6cff13ec8745300f64aff6b20430bee0c8bb07b` |
| Poseidon2T3 | `e3d95ff702c5522dfe14fd2e8a6c9bd522fe72b2914eea37864bbe4f57e8267c` |
| MockToken | `ff2d17dcd5c040e99d39123efce64810afa52485e167c92995cca8de1e3f5821` |

The transfer test uses `Policy::NONE`, one mock asset and an initial deposit of 10 units. For seeds 1, 2 and 3 it pays either 10 or 7. Each run then checks both wallets, spends the recipient's note in a withdrawal and verifies the pool and recipient balances. Each receipt record includes the inner verifier call and its BN254 precompile charges. For transfers only, the test collects every slot touched by a top-level SSTORE and reads it in the preceding block and the receipt block. It counts distinct zero-to-nonzero changes. Anvil mines a block for each transaction. The test asserts that all transfer SSTOREs occur at the top level.

## The same transfers under Glamsterdam

[A second set of receipts](glamsterdam/README.md) repeats the six tests with Anvil 1.10.1 under the Prague, Osaka and Amsterdam rules. Prague and Osaka give the receipts above. Under Amsterdam the transfer that creates two notes costs 808,520 gas, of which 391,680 is the charge for four new storage slots.

## Vary the model

The [calculation](model.py) follows [EIP-8141](https://github.com/ethereum/EIPs/blob/43e55e93efa6f3be2a1bc7a95f35ecf3306c4391/EIPS/eip-8141.md#gas-accounting), [EIP-8037](https://github.com/ethereum/EIPs/blob/43e55e93efa6f3be2a1bc7a95f35ecf3306c4391/EIPS/eip-8037.md#specification), [EIP-8288](https://github.com/ethereum/EIPs/blob/43e55e93efa6f3be2a1bc7a95f35ecf3306c4391/EIPS/eip-8288.md#gas-accounting) and the [leanPCS draft](https://github.com/leanEthereum/leanPCS/blob/053995903ac65b735b85cfc891de23bec009efa4/eip-draft_leanPCS.md#eip-8141-integration). The drafts are not yet a single executable specification. The size calculation builds synthetic byte strings with the assumed lengths and byte counts. They are not signed transactions.

- The self-paying account already exists. It has a signature proof, an optional leanPCS proof, a self-approval and a zero-value application call. There are no extra nonce keys or blobs.
- The signature key is either a padded 20-byte ECDSA address or a 32-byte leanSPHINCS key hash. The message field is 32 zero bytes for the canonical signature hash. For costing I assume no additional zeros in the address or key hash. EIP-8141 charges the proof tail at 16 gas per byte.
- Signature frames have execution limits of 4,000 or 22,000. The optional echo proof has a limit of 5,000, a 64-byte nonzero claim header and an 84-byte proof. Proof frames are billed for their entire limits. The self-approval limit is 25,000. The application has execution and state limits of 500,000 each. The last two frames pay actual modeled usage.
- With one statement and leanSPHINCS, the validation budget used is `22,000 + 5,000 + 25,000 + 30,000 = 82,000`. This checks a numerical limit only. Transaction acceptance, wallet signing, wrapper generation, the new verifier and delivery of post-quantum encrypted notes remain untested.
- The application data allowance is the same in both columns. Substituting a different proof encoding, different encrypted messages or more state writes requires new sizes. Change `app_bytes`, `zeros`, `slots` or `common` below to see their effect. The last two parameters passed as verifier costs are proxies from different experiments.

```sh
python3 -B - <<'PY'
from model import gas_case
for pcs, check in [(False, 201218), (True, 16013)]:
    for common in [150000, 270053, 300000]:
        v = gas_case("leanSPHINCS", pcs, slots=4, app_bytes=2564,
                     zeros=1534, verify=check, common=common)
        print(pcs, common, v["total"])
PY
```

The two cases coincide at 270,053 under these assumptions. The true cost of a deployed private transfer remains unknown.

## Aggregate the wallet signature

[A second calculation](aggregated_signature.py) replaces the inline leanSPHINCS proof frame with an EIP-8288 dependency frame and adds that EIP's charge for the dependency proof. Everything else follows `model.py`. It also reprices the leanPCS case with two ML-KEM-768 ciphertexts, and gives the largest calldata a transaction can carry at 64 gas per byte under the 2²⁴ gas cap.

```sh
python3 -B aggregated_signature.py | diff -u aggregated_signature.json -
```

EIP-8288 gives the dependency a 32-byte leanSPHINCS key and EIP-8141 a 36-byte one. The calculation follows the 96-byte triple as EIP-8288 writes it.
