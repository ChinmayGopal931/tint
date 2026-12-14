# Post-quantum ports of RAILGUN and Privacy Pools, and what each change costs

This directory ports the smart contracts of two deployed Ethereum privacy protocols, RAILGUN and Privacy Pools, towards the post-quantum pool that EIP-8182 and its companion drafts describe. It applies the recommended changes one at a time, runs every version on a local Anvil under today's rules (Osaka) and under Glamsterdam's (Amsterdam), and splits every receipt into its parts.

It is an engineering port for measuring cost. Nothing here is secure, private or post-quantum because it runs. The proofs are not checked on the local chain (a stub stands where the check goes), the circuits are not part of this work, several protocol pieces exist only as drafts, and the section [What would still need design or proof](#what-would-still-need-design-or-proof) lists what is missing.

Every number below is marked as one of three kinds:

- **ran**: measured here, from a receipt or a step trace of a transaction that ran on Anvil 1.10.1;
- **read**: taken from a document or another measurement, with its source;
- **inferred** or **estimated**: computed from measured parts and the constants of the EIP texts, with the inputs given.

## Terms

- **Groth16 check.** The pairing check on the BN254 curve that the original contracts run for every proof. In RAILGUN it includes reading the verifying key from storage; in Privacy Pools the key is in the verifier's code.
- **leanPCS check.** Under the [leanPCS draft](https://github.com/leanEthereum/leanPCS/blob/053995903ac65b735b85cfc891de23bec009efa4/eip-draft_leanPCS.md), a hash-based proof is checked in two parts. A contract runs the small part in the EVM: the *PIOP*, mostly Fiat-Shamir hashing and binary-field arithmetic. The large part, the polynomial commitment openings, is proven once per block for all transactions by an aggregate STARK ([EIP-8288](https://github.com/ethereum/EIPs/blob/43e55e93efa6f3be2a1bc7a95f35ecf3306c4391/EIPS/eip-8288.md)). The PIOP runs on an EVM with one extra instruction for field multiplication, so it cannot run on an ordinary chain.
- **PIOP verifier and stub.** The contract that runs the small part. On Anvil, the port calls a stub at that place ([`railgun/src/PcsVerifierStub.sol`](railgun/src/PcsVerifierStub.sol)) that accepts every proof and costs 57 gas (55 in the Privacy Pools build, compiled for a newer EVM).
- **Placeholder.** 16,013 gas per proof, used in place of the stub's own gas. It is the measured execution of the leanPCS check for a Tint spend at 2^23 rows ([`../comparison/results.json`](../comparison/results.json), case `change`). The check reads 273 bytes, of which 208 are the proof transcript the pool forwards; the port puts 208 transcript bytes in the calldata. The circuits rebuilt for these two protocols in [`../pools`](../pools/README.md) report 15,753 gas for RAILGUN 1x2 and 1x3 (2^22 rows) and 16,013 for RAILGUN 2x2, 2x3 and Privacy Pools (2^23 rows), with the same 273 bytes (read).
- **Frame transaction.** The transaction type of [EIP-8141](https://github.com/ethereum/EIPs/blob/43e55e93efa6f3be2a1bc7a95f35ecf3306c4391/EIPS/eip-8141.md): a list of frames that validate, approve payment and execute. Proof frames carry signatures (for example leanSPHINCS) or proofs. A mempool simulates at most `MAX_VERIFY_GAS` = 100,000 gas of validation.
- **Keyed nonce.** [EIP-8250](https://github.com/ethereum/EIPs/blob/43e55e93efa6f3be2a1bc7a95f35ecf3306c4391/EIPS/eip-8250.md) lets a frame transaction consume single-use nonce keys of its sender. A pool that is the sender can use its nullifiers as keys: the protocol refuses a used key before execution. Each key costs 12,100 gas of intrinsic execution and 97,920 of state gas.
- **Recent roots.** [EIP-8272](https://github.com/ethereum/EIPs/blob/43e55e93efa6f3be2a1bc7a95f35ecf3306c4391/EIPS/eip-8272.md): a contract at a fixed address where any source writes one root per slot into a ring of 8,192 entries, and a `recent_root_verify` frame that checks a root before validation runs.
- **New-storage charge.** What a transaction pays because a storage slot goes from zero to nonzero, or an account is created. Under Osaka it is 17,100 per slot (the 20,000 of a new slot less the 2,900 of an overwrite) and 25,000 per account. Under Amsterdam it is state gas ([EIP-8037](https://github.com/ethereum/EIPs/blob/43e55e93efa6f3be2a1bc7a95f35ecf3306c4391/EIPS/eip-8037.md)): 97,920 per slot and 183,600 per account. The rest of the write stays in the line of the code that made it.
- **Calldata floor.** [EIP-7976](https://github.com/ethereum/EIPs/blob/43e55e93efa6f3be2a1bc7a95f35ecf3306c4391/EIPS/eip-7976.md) under Amsterdam: a transaction pays at least 64 gas for every byte of calldata (Osaka, by EIP-7623: 10 gas per token). It did not bind in any measured transaction.
- **Fresh and steady.** *Fresh*: the private operation is the first one after deployment and the minimum setup. *Steady*: the same operation in a pool warmed up as described in [Scenarios](#scenarios).

## The checklist and its sources

The EIP texts are those at ethereum/EIPs commit [`43e55e93`](https://github.com/ethereum/EIPs/tree/43e55e93efa6f3be2a1bc7a95f35ecf3306c4391/EIPS) and the leanPCS draft at leanEthereum/leanPCS commit `05399590` (read). Each item below cites the passage it comes from.

**1. Keccak-256 in place of Poseidon for the Merkle tree and the commitments, on chain.**
EIP-8182, section 1: "All hashes defined by this EIP—Merkle trees, note commitments, nullifiers, account leaves, rule commitments, and action commitments—MUST use **Keccak-256**". Its rationale, "Keccak-256 Throughout": Keccak "eliminates prime-field range reductions, uses the native `KECCAK256` opcode for cheap on-chain tree updates, and leaves zero elliptic-curve assumptions in the pool proof system".
- RAILGUN (change file `1-keccak-tree-and-commitments.patch`, not published: see [licences](#pinned-versions-and-licences)): the tree's node hash (`Commitments.hashLeftRight`) and the note commitment computed at shield and unshield (`RailgunLogic.hashCommitment`) become Keccak-256. The PoseidonT3 and PoseidonT4 libraries are no longer linked. While the Groth16 check is still in place the outputs are reduced into its field, so that this step changes the hash and nothing else; step 2 removes the reduction.
- Privacy Pools ([patch](privacypools/patches/1-keccak-tree-and-commitments.patch)): the deposit commitment becomes Keccak-256 and the lean incremental Merkle tree hashes with Keccak-256. The tree library comes from the npm package `@zk-kit/lean-imt.sol` 2.0.0, not from the repository, so the patch adds a renamed copy, `KeccakLeanIMT.sol`, whose only changes are the hash ([diff against zk-kit](privacypools/patches/reference-lean-imt-step-1-vs-zk-kit-2.0.0.patch)).

**2. The Groth16 verifier replaced by a leanPCS check.**
leanPCS draft, abstract: "A STARK check splits into a cheap part (the PIOP), run by a **PIOP contract** in the EVM, and a heavy part (PCS openings ...), which every block aggregates into one STARK with EIP-8288." EIP-8182, section 6: the pool runs "a compact EVM PIOP checker (using `MULFIELD`) that binds the public inputs ... to the required `PCS_claim` hashes".
- RAILGUN (change file `2-leanpcs-check.patch`, not published: see [licences](#pinned-versions-and-licences)): the proof field of a transaction becomes the transcript bytes. Per transaction shape the contract stores the address of a PIOP verifier where it stored a Groth16 verifying key, computes the public digest, and calls the verifier with `(digest, merkleRoot, transcript, frame index)`, the interface of the verifier contracts in the leanPCS repository. The digest is Keccak-256 of the original public signals in the circuit's order (`merkleRoot`, `boundParamsHash`, nullifiers, commitments) and a zero flag byte, as the rebuilt circuit in [`../pools`](../pools/README.md) defines it. Reductions into the BN254 field go: in the tree and commitment hashes, in `hashBoundParams`, in the token identifier, and the range check on a note's public key. The gas-estimation bypass is kept.
- Privacy Pools ([patch](privacypools/patches/2-leanpcs-check.patch)): the proof structures carry the transcript bytes and the same eight (ragequit: four) public signals. The pool calls the PIOP verifier with the digest (Keccak-256 of the eight signals and a zero flag byte, as in [`../pools`](../pools/README.md)) and the state root. The reductions into the BN254 field go from the scope, the label, the context, the commitment and the tree.

**3. In-circuit elliptic-curve signatures replaced by a hash-based ownership check.**
EIP-8182, section 1: "The mandatory pool proof system uses hash-based zero-knowledge STARKs with no elliptic-curve assumptions". Section 4.2: account rules "define their own credential checks (`leanSPHINCS`, multisig, social recovery, timelocks)", proven inside the pool's recursive proof.
- RAILGUN: **no contract change**. RAILGUN checks an EdDSA signature over BabyJubJub inside its circuit, over the hash of the public signals. The circuits work in [`../pools`](../pools/README.md) replaces it by knowledge of the preimage of the public key, and keeps the same public signals. The contract therefore handles exactly the same public inputs, and the step costs nothing on chain. The public inputs would change only under EIP-8182's own model, where notes belong to Ethereum addresses with a private rule program and the proof also opens an account tree (a new public input `accountRoot`, and an account tree the contract keeps). That is a different ownership model, not a requirement of post-quantum security, so it was not adopted.
- Privacy Pools: **does not apply**. Ownership is already knowledge of a hash preimage (the nullifier and the secret); there is no signature in the circuit. Its hash becomes Keccak-256 in the circuit, which item 1 covers on chain.

**4. Note delivery encrypted with ML-KEM-768 where the protocol publishes ciphertexts.**
EIP-8182, section 3.3: each spend carries `deliveryData`, and "companion ERCs and wallets standardize constant-size post-quantum note encryption"; its security considerations warn that note delivery is "exposed to harvest-now-decrypt-later adversaries". The EIP names no scheme. ML-KEM-768 (FIPS 203) has 1,088-byte ciphertexts.
- RAILGUN (change file `4-ml-kem-note-delivery.patch`, not published: see [licences](#pinned-versions-and-licences)): each output's ciphertext carries an ML-KEM-768 ciphertext of 1,088 bytes in place of the two blinded Curve25519 viewing keys (64 bytes); the sender, who can no longer derive the shared key from its own viewing key, gets the 32-byte shared secret encrypted to itself in the annotation data (48 bytes become 80). A shield carries a KEM ciphertext in place of the 32-byte ephemeral shield key. The contract only stores and emits these bytes, so the change is a struct change; the bytes are random in the measurements.
- Privacy Pools: **does not apply**. The protocol publishes no ciphertexts: a depositor derives every note from its own keys, and the new commitment of a partial withdrawal belongs to the same depositor.

**5. Nullifiers and roots handled as EIP-8182 does: keyed nonces and recent roots.**
EIP-8182, section 2: "Spent note nullifiers are stored exclusively in EIP-8250 `NONCE_MANAGER` as single-use keyed nonces ... under `tx.sender = SHIELDED_POOL_ADDRESS`", and on every mutation the pool "publishes a combined `stateRoot` ... to EIP-8272 `RECENT_ROOT_ADDRESS`". EIP-8250, motivation: keyed nonces let each spend pick "a nonce domain ... derived from a privacy nullifier". EIP-8272, motivation: "Privacy applications ... prove spends against a recent tree root". Both work only inside frame transactions, and keyed nonces only when the pool is the sender: EIP-8250 stores keys under `(sender, key)`, and a nullifier sent from two senders would be two keys ([ethresear.ch/t/26223](https://ethresear.ch/t/26223), read).
- RAILGUN (change file `5-recent-roots-and-keyed-nonces.patch`, not published: see [licences](#pinned-versions-and-licences)): the contract no longer stores nullifiers or a root history. After each insertion it writes the new root to the EIP-8272 contract (one root source per tree), and it no longer checks the root itself.
- Privacy Pools ([patch](privacypools/patches/5-recent-roots-and-keyed-nonces.patch)): the same for withdrawals; the 64-root ring is replaced by writing to the EIP-8272 contract, and the Entrypoint also publishes each ASP root there. Two consequences need design (see below): the ASP root a withdrawal proves against becomes *any recent* root instead of *the latest*, and a ragequit, which the original depositor sends from its own address, can no longer see whether a note was withdrawn.
- On Anvil this step runs only under Amsterdam rules: the EIP-8272 contract reads `SLOTNUM` ([EIP-7843](https://github.com/ethereum/EIPs/blob/43e55e93efa6f3be2a1bc7a95f35ecf3306c4391/EIPS/eip-7843.md)), which Osaka does not define (ran: the write reverts under `--hardfork osaka` and succeeds under `amsterdam`, and Anvil's `SLOTNUM` returns 0; `protocol_contracts_measured` in [`results.json`](results.json)). The keyed-nonce charges and the recent-root frame are added in the frame-transaction estimates.

**6. Authorization by frame transaction.**
EIP-8141, motivation: frame transactions provide "a native off-ramp from the elliptic curve based cryptographic system used to authenticate transactions today, to post-quantum (PQ) secure systems"; its `LEANSPHINCS_VERIFIER` checks a 5,646-byte leanSPHINCS signature for 21,200 gas. EIP-8288 aggregates such signatures into the block's proof instead, for 3,000 gas of frame execution and 30,000 of dependency-proof gas each (as [`../gas/aggregated_signature.py`](../gas/aggregated_signature.py) models it). EIP-8182, section 5.2: spends "execute as self-paying frame transactions with `tx.sender = SHIELDED_POOL_ADDRESS`".
- Both protocols, two shapes, estimated in [Frame transactions](#frame-transactions-estimates): a leanSPHINCS wallet that signs and pays (signature inline or aggregated), and the pool paying for itself with the proof as authorization. No contract change was made for this item: the `VERIFY` entry point a self-paying pool needs uses instructions (`APPROVE`, `TXPARAM`, `FRAMEPARAM`, `HASCLAIM`) that no local chain here runs.

**Added and dropped items.** The sources contain three more requirements; none was applied as a contract change, for the reasons given.
- *Binding the proof to the transaction.* With no relayer, a proof sent with a self-paying frame transaction must bind the transaction's fees and frames, or anyone could re-wrap it (EIP-8182 section 5.2, "Whole-transaction binding", its `envelopeHash`; [ethresear.ch/t/25889](https://ethresear.ch/t/25889), section 2). It belongs to the self-paying shape; its cost is in the 1,000-gas allowance for the pool's checks in the estimate.
- *Durable settlement.* Keyed nonces are consumed when payment is approved and stay consumed if settlement later reverts, so EIP-8182 credits withdrawals to a `claimable` mapping and delivers them in a trailing frame (section 5.2, invariant 2). A Privacy Pools withdrawal paid by the pool would need this; the estimate keeps the direct transfer and gives the extra cost separately.
- *Fixed 3-in / 3-out arity* (EIP-8182 section 3.2) is a choice for one canonical pool that pays its gas in ETH. It is not a post-quantum requirement, so the ports keep each protocol's shapes.

## Pinned versions and licences

| Item | Version | Licence |
|---|---|---|
| RAILGUN contracts, [Railgun-Privacy/contract](https://github.com/Railgun-Privacy/contract/tree/36bcf5ed7cf94bfafb6e1a303e1832c769c16780) | `36bcf5ed7cf94bfafb6e1a303e1832c769c16780` (2026-08-15, head of `main` when cloned) | None granted: `package.json` says `UNLICENSED`, every Solidity file says `SPDX-License-Identifier: UNLICENSED`, there is no licence file. |
| RAILGUN circuits, [Railgun-Privacy/circuits-v2](https://github.com/Railgun-Privacy/circuits-v2/tree/0aa2d13763a9fcfbb7b7ea9c02e004e71f1394bb) | `0aa2d13763a9fcfbb7b7ea9c02e004e71f1394bb` (read only, for the public signals) | None granted: `License.md` says "No License is provided for any party under any circumstances." |
| Privacy Pools, [0xbow-io/privacy-pools-core](https://github.com/0xbow-io/privacy-pools-core/tree/6f82c0b7ca0e8cfdbcb693cc15af35a457ab978a) | `6f82c0b7ca0e8cfdbcb693cc15af35a457ab978a` | Apache-2.0 (repository and contracts); the snarkjs-generated verifiers say GPL-3.0. |
| npm packages the contracts import | OpenZeppelin 4.9.6 and 4.9.6 upgradeable (RAILGUN); OpenZeppelin 5.1.0 and 5.0.2 upgradeable, `@zk-kit/lean-imt.sol` 2.0.0, `poseidon-solidity` 0.0.5 (Privacy Pools) | MIT. The installed tarballs' integrity hashes equal those in the upstream lockfiles (ran, checked by [`reproduce.sh`](reproduce.sh)). |
| `circomlibjs` | 0.1.7, as in RAILGUN's lockfile | GPL-3.0. Used at build time only, to generate RAILGUN's PoseidonT3 and PoseidonT4 library bytecode exactly as RAILGUN's own deploy task does ([`harness/poseidon_artifacts.mjs`](harness/poseidon_artifacts.mjs)); nothing of it is published here. |
| leanPCS, [leanEthereum/leanPCS](https://github.com/leanEthereum/leanPCS/tree/053995903ac65b735b85cfc891de23bec009efa4) | `053995903ac65b735b85cfc891de23bec009efa4` (read only) | MIT or Apache-2.0 |
| EIP texts | ethereum/EIPs `43e55e93efa6f3be2a1bc7a95f35ecf3306c4391` | CC0 |
| Foundry | 1.10.1 (`anvil` and `forge`, commit `7c15a1dd`), by explicit path with their own `HOME` | |
| Solidity | 0.8.17, optimizer 200 runs, EVM `london` (RAILGUN: its Hardhat settings); 0.8.28, optimizer 10,000 runs, EVM `cancun`, no IR (Privacy Pools: its `foundry.toml` default profile) | |

**What is published here.** The patches are unified diffs against the pinned commits, so they contain the changed lines and three lines of context around each change. For Privacy Pools that is Apache-2.0 code, and `KeccakLeanIMT.sol` is MIT code from zk-kit with its notice kept, so those patches are in this repository. One of them, `measure-groth16-answer-ignored.patch`, changes a generated verifier that is GPL-3.0 and is offered under that licence. **The RAILGUN patches are not in this repository.** Their context and removed lines are fragments of code for which RAILGUN grants no licence. Each RAILGUN change is described under the checklist above, and the receipts for every step are in [`railgun/raw`](railgun/raw). The new files ([`railgun/src/PcsVerifierStub.sol`](railgun/src/PcsVerifierStub.sol)) and everything in [`harness/`](harness) are this work's own.

## Files

- `railgun/patches/` (not published, see above) and [`privacypools/patches/`](privacypools/patches): one patch per checklist item, applied in order (`1-...`, `2-...`, `4-...`, `5-...`), the cumulative `full-port.patch`, and the measurement-only patches (`measure-...`). RAILGUN patches apply at the repository root; Privacy Pools patches apply in `packages/contracts`.
- [`railgun/src/PcsVerifierStub.sol`](railgun/src/PcsVerifierStub.sol): the stub PIOP verifier, used by both ports.
- [`railgun/raw/`](railgun/raw) and [`privacypools/raw/`](privacypools/raw): one file per rule set and build, one record per measured transaction: its receipt, the gas split, the gas of every Solidity function it ran, the checks, and the transaction hash.
- [`results.json`](results.json): every table below, the Groth16 lines, the Poseidon check, the measured protocol contracts and the frame-transaction estimates.
- [`harness/`](harness): the scripts. [`evm.py`](harness/evm.py) (Keccak-256, ABI encoding, Anvil), [`build.py`](harness/build.py) (copy, patch, build, source maps), [`split.py`](harness/split.py) (the gas split), [`railgun.py`](harness/railgun.py) and [`run_railgun.py`](harness/run_railgun.py), [`run_privacypools.py`](harness/run_privacypools.py), [`poseidon.py`](harness/poseidon.py) (circomlib's Poseidon, to recompute the original trees), [`frames.py`](harness/frames.py) (the estimates), [`summarize.py`](harness/summarize.py), [`diffdirs.py`](harness/diffdirs.py) (writes the patches).
- [`reproduce.sh`](reproduce.sh): everything from scratch.

## How the measurements were made

**The chain.** Anvil 1.10.1 with `--hardfork osaka` for today's rules and `--hardfork amsterdam` for Glamsterdam's, as documented in [`../gas/glamsterdam/README.md`](../gas/glamsterdam/README.md). Gas price and base fee are zero, so balances move only by the amounts transferred. Measured transactions carry a gas limit of 16,000,000 (Osaka) or 20,000,000 (Amsterdam); above the EIP-7825 cap of 2^24 the difference becomes the state-gas reservoir, so state gas never draws on the execution gas the step trace counts (asserted for every transaction).

**Deployment.** RAILGUN as its `deploy:test` task does: the two Poseidon libraries from circomlibjs, the logic contract behind its `PausableUpgradableProxy` and `ProxyAdmin`, fees of 25 basis points, a test ERC-20 token, and verifying keys for the shapes 1x1, 1x2, 2x2 and 2x3. Privacy Pools as `script/BaseDeploy.s.sol` with the Ethereum mainnet parameters of `script/Deploy.s.sol`: both verifiers, the Entrypoint behind an `ERC1967Proxy`, the native-ETH pool (`PrivacyPoolSimple`) with minimum deposit 0.01 ETH, vetting fee 0.5 % and maximum relay fee 1 %, and one ASP root.

**The operations.** RAILGUN: private transfers of shapes 1x2, 2x2 and 2x3 (three outputs: the recipient, the change and the broadcaster's fee note), sent through `transact` with an empty unshield. Each output carries a ciphertext of the size the repository's own note helper produces (`helpers/logic/note.ts`: 4 words, two 32-byte keys, 48 bytes of annotation, an empty memo). Privacy Pools: a partial withdrawal of 0.4 ETH from a 0.995 ETH note, relayed through `Entrypoint.relay` with a 0.5 % relay fee to a fresh recipient address, the path the 0xbow app uses ([`docs/docs/protocol/withdrawal.md`](https://github.com/0xbow-io/privacy-pools-core/blob/6f82c0b7ca0e8cfdbcb693cc15af35a457ab978a/docs/docs/protocol/withdrawal.md)).

**Proofs.** No valid Groth16 proof is used. RAILGUN's verifier runs the whole Groth16 check and then returns true because the transaction comes from `0x...dEaD`, its own gas-estimation bypass (`Verifier.sol`, `VERIFICATION_BYPASS`); the RAILGUN measurements are sent from that address. Privacy Pools has no bypass, so its Groth16 builds carry a measurement-only patch ([`measure-groth16-answer-ignored.patch`](privacypools/patches/measure-groth16-answer-ignored.patch)) that lets the verifier run in full and ignores its answer. The proof and verifying-key points are the BN254 generators, valid points, so every precompile call costs what it costs for a real proof; the pairing returns false and the bypass ignores it. The verifying keys stored for RAILGUN have the deployed layout (the real IPFS hash strings, one IC point per public signal plus one), so the storage reads cost what they cost on mainnet. In the leanPCS builds the stub accepts the random 208-byte transcript.

<a id="scenarios"></a>**Scenarios.**
- *Fresh*: deploy, then the minimum setup (RAILGUN: one shield of as many notes as the transfer spends; Privacy Pools: one deposit), then the measured operation. RAILGUN gets a new deployment for each shape.
- *Steady*: RAILGUN: 10 shields of 100 notes each, then 20 transfers of shape 2x2, then the three measured transfers in sequence, each spending notes from the warm-up (leaf indices 1,040, 1,043 and 1,046 at the start of the measured insertions). Privacy Pools: 1,000 deposits, then 20 relayed partial withdrawals, then the measured withdrawal (tree of 1,020 leaves, depth 10; the 64-entry root ring has wrapped). Both are deterministic, so every build sees the same sequence and the same tree positions.
- For step 5, Anvil's `SLOTNUM` always returns 0, so every root goes to entry 0 of the pool's ring in the EIP-8272 contract. *Fresh* clears that entry before the measured transaction (`anvil_setStorageAt`), as for a pool whose ring has not wrapped; *steady* leaves the older root there, as for a ring that has wrapped after 8,192 slots.

**Checks** (ran, every build, every scenario; results in each raw record): the on-chain Merkle root equals the root recomputed off chain with the build's hash (circomlib's Poseidon in [`poseidon.py`](harness/poseidon.py), or Keccak-256); spending a used nullifier is refused; a transaction against an unknown root is refused (and, for Privacy Pools, against a stale ASP root); and the balances: RAILGUN's shield (fresh scenario) moves the value less 0.25 % into the pool and the fee to the treasury, and an unshield to a fresh address pays out the value less 0.25 %; Privacy Pools' recipient gets the withdrawal less the relay fee, the relayer gets the fee, the pool loses the withdrawn amount and the Entrypoint keeps nothing. In step 5 the contract no longer refuses a used nullifier or an unknown root: the protocol does, through keyed nonces and the recent-root frame, which Anvil does not run. That is recorded, not counted as a pass.

**The split** ([`harness/split.py`](harness/split.py)). Every step of Anvil's step trace is given its own gas: the drop in its frame's gas counter to the frame's next step, less what any callee used; under Amsterdam the same is done with the state-gas reservoir. Each step's instruction is mapped to the Solidity function it belongs to through solc's source map. Then:

| Line | What it holds |
|---|---|
| Intrinsic and calldata | Base cost and calldata at 4 or 16 gas a byte, from the transaction bytes under the fork's rules (21,000 under Osaka; 12,000 + 3,000 for the recipient's access under Amsterdam). Of which: the ABI-encoded note ciphertexts and the proof. |
| Proof check | RAILGUN: every step in `Verifier.verify` and `Snark.*` (except `hashBoundParams`), with the precompile calls they make. Privacy Pools: the call to the verifier contract and everything in it. In the leanPCS builds: the digest, the call and the stub. |
| Tree insertion | Every step of the tree code (RAILGUN `Commitments.insertLeaves` and `hashLeftRight`; Privacy Pools the lean tree's `_insert` and `State._insert`), less new-storage charges. *Of which hashing*: the Poseidon library calls with their call cost, or the Keccak steps of the node hash. |
| New storage | The new-slot and new-account charges defined in [Terms](#terms), wherever they occur. |
| Logs | `LOG0` to `LOG4`. |
| Token or ETH transfers | Calls to the token, calls that send ETH, and everything their callees do. |
| Everything else | The rest: dispatch, ABI decoding, validation, the bound-parameter hash, events' memory work, the proxy, the Entrypoint's own logic, net of storage refunds. |

The lines add up to the receipt exactly, or the script stops (asserted for every transaction). The refund is read off the receipt, because Anvil's step trace has no refund counter.

## Results

### What the numbers say

All figures in this subsection are ran, except where a figure includes the placeholder (inferred) or comes from the frame-transaction model (estimated). Steady state, Amsterdam rules, unless said otherwise.

- **The Poseidon tree is the largest single cost of a RAILGUN transfer, and Keccak-256 removes almost all of it.** Each node hash is a call to circomlibjs's PoseidonT3 library: 29,105 gas, 31,605 for the first (cold) call under Osaka and 32,005 under Amsterdam. Two or three new leaves take 16 to 19 calls, 468,180 to 555,495 gas under Osaka. With Keccak-256 the same hashes cost about 1,400 to 4,500 gas, and a 2x2 transfer drops from 1,133,907 to 599,619 gas under Osaka and from 1,513,867 to 979,179 under Amsterdam. In Privacy Pools, poseidon-solidity's library is cheaper per call (18,329 gas; the first call 20,829 under Osaka and 21,229 under Amsterdam) and the lean tree needs fewer hashes (8 at 1,020 leaves), so hashing falls from 149,532 to 592 gas.
- **What remains of the tree is storage.** RAILGUN keeps a stored copy of the zero hashes and of the frontier (16 levels each), reads both, and rewrites the frontier on every insertion. With Keccak hashing that bookkeeping is most of the tree's cost: 127,000 to 138,000 gas under Osaka and 248,000 to 273,000 under Amsterdam, where [EIP-8038](https://github.com/ethereum/EIPs/blob/43e55e93efa6f3be2a1bc7a95f35ecf3306c4391/EIPS/eip-8038.md) raises the price of overwriting a slot. None of the checklist items changes it.
- **The Groth16 check costs 285,637 to 308,870 gas in RAILGUN and 238,053 to 238,453 in Privacy Pools** (by attribution; a build without the check gives 6,700 to 8,500 more for RAILGUN and about 2,300 more for Privacy Pools, see [The Groth16 check as its own line](#the-groth16-check-as-its-own-line)). The leanPCS check in its place costs 21,702 to 21,714 gas inside the RAILGUN contract under Osaka and 22,102 to 22,114 under Amsterdam, and 18,984 and 19,381 to 19,384 in Privacy Pools, with the placeholder (inferred): the placeholder, a cold call to the verifier, the digest and, for RAILGUN, the stored verifier address. A frame transaction that carries it adds 60,000 gas of `PCS_STATEMENT_GAS` and a 5,000-gas proof frame (estimated, see below).
- **The hash-based ownership check changes nothing on chain for RAILGUN**, because its signature check is inside the circuit and the public signals stay the same. It does not apply to Privacy Pools.
- **ML-KEM-768 ciphertexts add about 30,000 gas per output**: about 17,200 of calldata, 8,960 of logs and 4,200 of copying and hashing, 60,702 gas for a two-output RAILGUN transfer and 91,120 for three outputs (Amsterdam, steady). The calldata floor of EIP-7976 did not bind in any measured transaction.
- **New storage dominates under Amsterdam.** A RAILGUN transfer writes one new slot per nullifier and one for the new root, every time: 195,840 to 293,760 gas of state gas, fresh or steady. A Privacy Pools withdrawal writes a nullifier, the new leaf's index, and in a fresh pool the root ring and new tree levels; its recipient, a fresh address, is a new account (183,600 gas). Fresh, that is 673,200 of the 1,125,412 gas of the original withdrawal.
- **Recent roots remove the root-history slot in steady state; keyed nonces move the nullifier slots, they do not remove them.** The step-5 contracts publish each root to the EIP-8272 ring instead of a new slot, which saves 97,920 gas once the ring has wrapped (steady) and nothing before (fresh). The nullifier slots disappear from the contract but come back as EIP-8250 charges (12,100 gas of execution and 97,920 of state gas per nullifier), which only a frame transaction pays (estimated below).
- **Fresh and steady differ little for RAILGUN and a lot for Privacy Pools.** RAILGUN's frontier is written with nonzero values at initialization, and its nullifiers and roots are new slots every time, so a mature RAILGUN pool writes the same new slots as a new one; the differences between the two columns come from the leaf position (16, 17 or 18 hashes for two leaves). In Privacy Pools the root ring and the tree levels are new slots until the pool has some history, and the tree is deeper in steady state.

### Per operation

Every table below is generated from [`results.json`](results.json). Lines are defined in [The split](#how-the-measurements-were-made). "New storage" shows the number of new slots and new accounts in parentheses. Rows 0' are measurement-only builds. Row 3 needs no contract change. Row 5 is the contract side of item 5 only: it runs only under Amsterdam, and the charges the protocol adds for keyed nonces and recent roots are in the [frame-transaction estimates](#frame-transactions-estimates). The leanPCS check exists only inside frame transactions, so a step-2 or step-4 figure "with the placeholder" is the cost of the contract's work, not of a transaction anyone could send today.

### RAILGUN private transfer, 1 input and 2 outputs

Receipt gas (ran). For the leanPCS builds the first figure is the receipt with the stub and the second replaces the stub's own gas (57 or 55) with the 16,013-gas placeholder (inferred).

| Step | Osaka, fresh | Osaka, steady | Amsterdam, fresh | Amsterdam, steady |
|---|---:|---:|---:|---:|
| 0. Original | 1,077,397 | 1,036,621 | 1,383,437 | 1,328,361 |
| 0'. Original, Groth16 check removed | 785,022 | 744,249 | 1,091,062 | 1,035,989 |
| 1. Keccak-256 tree and commitments | 572,674 | 561,438 | 878,314 | 852,778 |
| 2. + leanPCS check | 288,641 → 304,597 | 277,423 → 293,379 | 594,681 → 610,637 | 569,163 → 585,119 |
| 3. + hash-based ownership check | same as step 2: no contract change | | | |
| 4. + ML-KEM-768 note delivery | 349,221 → 365,177 | 338,135 → 354,091 | 655,261 → 671,217 | 629,875 → 645,831 |
| 5. + recent roots, keyed nonces (contract side) | not runnable | not runnable | 544,017 → 559,973 | 420,711 → 436,667 |

Split, Osaka rules, fresh (ran; the proof check with the placeholder is inferred):

| Step | Intrinsic and calldata (of which ciphertexts) | Proof check (with placeholder) | Tree insertion (of which hashing) | New storage (slots, accounts) | Logs | Token or ETH transfers | Everything else | Receipt |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| 0. Original | 37,772 (9,500) | 285,637 | 638,006 (501,762) | 34,200 (2, 0) | 13,770 | 0 | 68,012 | 1,077,397 |
| 0'. Original, Groth16 check removed | 37,772 (9,500) | 93 | 637,998 (501,754) | 34,200 (2, 0) | 13,770 | 0 | 61,189 | 785,022 |
| 1. Keccak-256 tree and commitments | 37,784 (9,500) | 285,637 | 137,706 (1,462) | 34,200 (2, 0) | 13,770 | 0 | 63,577 | 572,674 |
| 2. + leanPCS check | 38,860 (9,500) | 5,746 (21,702) | 140,354 (4,110) | 34,200 (2, 0) | 13,770 | 0 | 55,711 | 288,641 |
| 4. + ML-KEM-768 note delivery | 73,116 (43,756) | 5,746 (21,702) | 140,354 (4,110) | 34,200 (2, 0) | 31,690 | 0 | 64,115 | 349,221 |

Split, Osaka rules, steady (ran; the proof check with the placeholder is inferred):

| Step | Intrinsic and calldata (of which ciphertexts) | Proof check (with placeholder) | Tree insertion (of which hashing) | New storage (slots, accounts) | Logs | Token or ETH transfers | Everything else | Receipt |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| 0. Original | 37,784 (9,500) | 285,637 | 597,912 (472,398) | 34,200 (2, 0) | 13,770 | 0 | 67,318 | 1,036,621 |
| 0'. Original, Groth16 check removed | 37,784 (9,500) | 93 | 597,906 (472,392) | 34,200 (2, 0) | 13,770 | 0 | 60,496 | 744,249 |
| 1. Keccak-256 tree and commitments | 37,784 (9,500) | 285,637 | 126,890 (1,376) | 34,200 (2, 0) | 13,770 | 0 | 63,157 | 561,438 |
| 2. + leanPCS check | 38,848 (9,488) | 5,746 (21,702) | 129,399 (3,885) | 34,200 (2, 0) | 13,770 | 0 | 55,460 | 277,423 |
| 4. + ML-KEM-768 note delivery | 73,236 (43,852) | 5,746 (21,702) | 129,399 (3,885) | 34,200 (2, 0) | 31,690 | 0 | 63,864 | 338,135 |

Split, Amsterdam rules, fresh (ran; the proof check with the placeholder is inferred):

| Step | Intrinsic and calldata (of which ciphertexts) | Proof check (with placeholder) | Tree insertion (of which hashing) | New storage (slots, accounts) | Logs | Token or ETH transfers | Everything else | Receipt |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| 0. Original | 31,772 (9,500) | 285,637 | 773,606 (502,162) | 195,840 (2, 0) | 13,770 | 0 | 82,812 | 1,383,437 |
| 0'. Original, Groth16 check removed | 31,772 (9,500) | 93 | 773,598 (502,154) | 195,840 (2, 0) | 13,770 | 0 | 75,989 | 1,091,062 |
| 1. Keccak-256 tree and commitments | 31,784 (9,500) | 285,637 | 272,906 (1,462) | 195,840 (2, 0) | 13,770 | 0 | 78,377 | 878,314 |
| 2. + leanPCS check | 32,860 (9,500) | 6,146 (22,102) | 275,554 (4,110) | 195,840 (2, 0) | 13,770 | 0 | 70,511 | 594,681 |
| 4. + ML-KEM-768 note delivery | 67,116 (43,756) | 6,146 (22,102) | 275,554 (4,110) | 195,840 (2, 0) | 31,690 | 0 | 78,915 | 655,261 |
| 5. + recent roots, keyed nonces (contract side) | 67,116 (43,756) | 6,146 (22,102) | 278,772 (4,091) | 97,920 (1, 0) | 31,690 | 0 | 62,373 | 544,017 |

Split, Amsterdam rules, steady (ran; the proof check with the placeholder is inferred):

| Step | Intrinsic and calldata (of which ciphertexts) | Proof check (with placeholder) | Tree insertion (of which hashing) | New storage (slots, accounts) | Logs | Token or ETH transfers | Everything else | Receipt |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| 0. Original | 31,784 (9,500) | 285,637 | 719,212 (472,798) | 195,840 (2, 0) | 13,770 | 0 | 82,118 | 1,328,361 |
| 0'. Original, Groth16 check removed | 31,784 (9,500) | 93 | 719,206 (472,792) | 195,840 (2, 0) | 13,770 | 0 | 75,296 | 1,035,989 |
| 1. Keccak-256 tree and commitments | 31,784 (9,500) | 285,637 | 247,790 (1,376) | 195,840 (2, 0) | 13,770 | 0 | 77,957 | 852,778 |
| 2. + leanPCS check | 32,848 (9,488) | 6,146 (22,102) | 250,299 (3,885) | 195,840 (2, 0) | 13,770 | 0 | 70,260 | 569,163 |
| 4. + ML-KEM-768 note delivery | 67,236 (43,852) | 6,146 (22,102) | 250,299 (3,885) | 195,840 (2, 0) | 31,690 | 0 | 78,664 | 629,875 |
| 5. + recent roots, keyed nonces (contract side) | 67,236 (43,852) | 6,146 (22,102) | 253,517 (3,866) | 0 (0, 0) | 31,690 | 0 | 62,122 | 420,711 |

### RAILGUN private transfer, 2 inputs and 2 outputs

Receipt gas (ran). For the leanPCS builds the first figure is the receipt with the stub and the second replaces the stub's own gas (57 or 55) with the 16,013-gas placeholder (inferred).

| Step | Osaka, fresh | Osaka, steady | Amsterdam, fresh | Amsterdam, steady |
|---|---:|---:|---:|---:|
| 0. Original | 1,079,146 | 1,133,907 | 1,466,006 | 1,513,867 |
| 0'. Original, Groth16 check removed | 774,334 | 829,090 | 1,161,194 | 1,209,050 |
| 1. Keccak-256 tree and commitments | 603,950 | 599,619 | 990,410 | 979,179 |
| 2. + leanPCS check | 307,521 → 323,477 | 303,130 → 319,086 | 694,381 → 710,337 | 683,090 → 699,046 |
| 3. + hash-based ownership check | same as step 2: no contract change | | | |
| 4. + ML-KEM-768 note delivery | 368,115 → 384,071 | 363,832 → 379,788 | 754,975 → 770,931 | 743,792 → 759,748 |
| 5. + recent roots, keyed nonces (contract side) | not runnable | not runnable | 531,742 → 547,698 | 422,507 → 438,463 |

Split, Osaka rules, fresh (ran; the proof check with the placeholder is inferred):

| Step | Intrinsic and calldata (of which ciphertexts) | Proof check (with placeholder) | Tree insertion (of which hashing) | New storage (slots, accounts) | Logs | Token or ETH transfers | Everything else | Receipt |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| 0. Original | 38,284 (9,488) | 297,238 | 603,184 (472,429) | 51,300 (3, 0) | 14,026 | 0 | 75,114 | 1,079,146 |
| 0'. Original, Groth16 check removed | 38,284 (9,488) | 93 | 603,177 (472,422) | 51,300 (3, 0) | 14,026 | 0 | 67,454 | 774,334 |
| 1. Keccak-256 tree and commitments | 38,272 (9,488) | 297,238 | 132,131 (1,376) | 51,300 (3, 0) | 14,026 | 0 | 70,983 | 603,950 |
| 2. + leanPCS check | 39,348 (9,488) | 5,752 (21,708) | 134,697 (3,942) | 51,300 (3, 0) | 14,026 | 0 | 62,398 | 307,521 |
| 4. + ML-KEM-768 note delivery | 73,616 (43,744) | 5,752 (21,708) | 134,697 (3,942) | 51,300 (3, 0) | 31,946 | 0 | 70,804 | 368,115 |

Split, Osaka rules, steady (ran; the proof check with the placeholder is inferred):

| Step | Intrinsic and calldata (of which ciphertexts) | Proof check (with placeholder) | Tree insertion (of which hashing) | New storage (slots, accounts) | Logs | Token or ETH transfers | Everything else | Receipt |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| 0. Original | 38,224 (9,452) | 297,238 | 657,167 (531,157) | 51,300 (3, 0) | 14,026 | 0 | 75,952 | 1,133,907 |
| 0'. Original, Groth16 check removed | 38,224 (9,452) | 93 | 657,157 (531,147) | 51,300 (3, 0) | 14,026 | 0 | 68,290 | 829,090 |
| 1. Keccak-256 tree and commitments | 38,224 (9,452) | 297,238 | 127,558 (1,548) | 51,300 (3, 0) | 14,026 | 0 | 71,273 | 599,619 |
| 2. + leanPCS check | 39,300 (9,452) | 5,752 (21,708) | 130,212 (4,202) | 51,300 (3, 0) | 14,026 | 0 | 62,540 | 303,130 |
| 4. + ML-KEM-768 note delivery | 73,676 (43,804) | 5,752 (21,708) | 130,212 (4,202) | 51,300 (3, 0) | 31,946 | 0 | 70,946 | 363,832 |

Split, Amsterdam rules, fresh (ran; the proof check with the placeholder is inferred):

| Step | Intrinsic and calldata (of which ciphertexts) | Proof check (with placeholder) | Tree insertion (of which hashing) | New storage (slots, accounts) | Logs | Token or ETH transfers | Everything else | Receipt |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| 0. Original | 32,284 (9,488) | 297,238 | 731,584 (472,829) | 293,760 (3, 0) | 14,026 | 0 | 97,114 | 1,466,006 |
| 0'. Original, Groth16 check removed | 32,284 (9,488) | 93 | 731,577 (472,822) | 293,760 (3, 0) | 14,026 | 0 | 89,454 | 1,161,194 |
| 1. Keccak-256 tree and commitments | 32,272 (9,488) | 297,238 | 260,131 (1,376) | 293,760 (3, 0) | 14,026 | 0 | 92,983 | 990,410 |
| 2. + leanPCS check | 33,348 (9,488) | 6,152 (22,108) | 262,697 (3,942) | 293,760 (3, 0) | 14,026 | 0 | 84,398 | 694,381 |
| 4. + ML-KEM-768 note delivery | 67,616 (43,744) | 6,152 (22,108) | 262,697 (3,942) | 293,760 (3, 0) | 31,946 | 0 | 92,804 | 754,975 |
| 5. + recent roots, keyed nonces (contract side) | 67,616 (43,744) | 6,152 (22,108) | 265,896 (3,904) | 97,920 (1, 0) | 31,946 | 0 | 62,212 | 531,742 |

Split, Amsterdam rules, steady (ran; the proof check with the placeholder is inferred):

| Step | Intrinsic and calldata (of which ciphertexts) | Proof check (with placeholder) | Tree insertion (of which hashing) | New storage (slots, accounts) | Logs | Token or ETH transfers | Everything else | Receipt |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| 0. Original | 32,224 (9,452) | 297,238 | 778,667 (531,557) | 293,760 (3, 0) | 14,026 | 0 | 97,952 | 1,513,867 |
| 0'. Original, Groth16 check removed | 32,224 (9,452) | 93 | 778,657 (531,547) | 293,760 (3, 0) | 14,026 | 0 | 90,290 | 1,209,050 |
| 1. Keccak-256 tree and commitments | 32,224 (9,452) | 297,238 | 248,658 (1,548) | 293,760 (3, 0) | 14,026 | 0 | 93,273 | 979,179 |
| 2. + leanPCS check | 33,300 (9,452) | 6,152 (22,108) | 251,312 (4,202) | 293,760 (3, 0) | 14,026 | 0 | 84,540 | 683,090 |
| 4. + ML-KEM-768 note delivery | 67,676 (43,804) | 6,152 (22,108) | 251,312 (4,202) | 293,760 (3, 0) | 31,946 | 0 | 92,946 | 743,792 |
| 5. + recent roots, keyed nonces (contract side) | 67,544 (43,660) | 6,152 (22,108) | 254,511 (4,164) | 0 (0, 0) | 31,946 | 0 | 62,354 | 422,507 |

### RAILGUN private transfer, 2 inputs and 3 outputs (with a broadcaster's fee note)

Receipt gas (ran). For the leanPCS builds the first figure is the receipt with the stub and the second replaces the stub's own gas (57 or 55) with the 16,013-gas placeholder (inferred).

| Step | Osaka, fresh | Osaka, steady | Amsterdam, fresh | Amsterdam, steady |
|---|---:|---:|---:|---:|
| 0. Original | 1,172,035 | 1,191,420 | 1,566,095 | 1,571,380 |
| 0'. Original, Groth16 check removed | 854,669 | 874,051 | 1,248,729 | 1,254,011 |
| 1. Keccak-256 tree and commitments | 637,794 | 627,626 | 1,031,454 | 1,007,186 |
| 2. + leanPCS check | 328,738 → 344,694 | 318,480 → 334,436 | 722,798 → 738,754 | 698,440 → 714,396 |
| 3. + hash-based ownership check | same as step 2: no contract change | | | |
| 4. + ML-KEM-768 note delivery | 419,786 → 435,742 | 409,600 → 425,556 | 813,846 → 829,802 | 789,560 → 805,516 |
| 5. + recent roots, keyed nonces (contract side) | not runnable | not runnable | 590,613 → 606,569 | 468,383 → 484,339 |

Split, Osaka rules, fresh (ran; the proof check with the placeholder is inferred):

| Step | Intrinsic and calldata (of which ciphertexts) | Proof check (with placeholder) | Tree insertion (of which hashing) | New storage (slots, accounts) | Logs | Token or ETH transfers | Everything else | Receipt |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| 0. Original | 43,400 (14,104) | 308,870 | 667,842 (531,118) | 51,300 (3, 0) | 17,610 | 0 | 83,013 | 1,172,035 |
| 0'. Original, Groth16 check removed | 43,400 (14,104) | 93 | 667,839 (531,115) | 51,300 (3, 0) | 17,610 | 0 | 74,427 | 854,669 |
| 1. Keccak-256 tree and commitments | 43,388 (14,104) | 308,870 | 138,272 (1,548) | 51,300 (3, 0) | 17,610 | 0 | 78,354 | 637,794 |
| 2. + leanPCS check | 44,488 (14,104) | 5,758 (21,714) | 141,135 (4,411) | 51,300 (3, 0) | 17,610 | 0 | 68,447 | 328,738 |
| 4. + ML-KEM-768 note delivery | 95,908 (65,512) | 5,758 (21,714) | 141,135 (4,411) | 51,300 (3, 0) | 44,490 | 0 | 81,195 | 419,786 |

Split, Osaka rules, steady (ran; the proof check with the placeholder is inferred):

| Step | Intrinsic and calldata (of which ciphertexts) | Proof check (with placeholder) | Tree insertion (of which hashing) | New storage (slots, accounts) | Logs | Token or ETH transfers | Everything else | Receipt |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| 0. Original | 43,400 (14,104) | 308,870 | 686,972 (560,482) | 51,300 (3, 0) | 17,610 | 0 | 83,268 | 1,191,420 |
| 0'. Original, Groth16 check removed | 43,400 (14,104) | 93 | 686,967 (560,477) | 51,300 (3, 0) | 17,610 | 0 | 74,681 | 874,051 |
| 1. Keccak-256 tree and commitments | 43,388 (14,104) | 308,870 | 128,124 (1,634) | 51,300 (3, 0) | 17,610 | 0 | 78,334 | 627,626 |
| 2. + leanPCS check | 44,428 (14,092) | 5,758 (21,714) | 130,974 (4,484) | 51,300 (3, 0) | 17,610 | 0 | 68,410 | 318,480 |
| 4. + ML-KEM-768 note delivery | 95,920 (65,536) | 5,758 (21,714) | 130,974 (4,484) | 51,300 (3, 0) | 44,490 | 0 | 81,158 | 409,600 |

Split, Amsterdam rules, fresh (ran; the proof check with the placeholder is inferred):

| Step | Intrinsic and calldata (of which ciphertexts) | Proof check (with placeholder) | Tree insertion (of which hashing) | New storage (slots, accounts) | Logs | Token or ETH transfers | Everything else | Receipt |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| 0. Original | 37,400 (14,104) | 308,870 | 803,442 (531,518) | 293,760 (3, 0) | 17,610 | 0 | 105,013 | 1,566,095 |
| 0'. Original, Groth16 check removed | 37,400 (14,104) | 93 | 803,439 (531,515) | 293,760 (3, 0) | 17,610 | 0 | 96,427 | 1,248,729 |
| 1. Keccak-256 tree and commitments | 37,388 (14,104) | 308,870 | 273,472 (1,548) | 293,760 (3, 0) | 17,610 | 0 | 100,354 | 1,031,454 |
| 2. + leanPCS check | 38,488 (14,104) | 6,158 (22,114) | 276,335 (4,411) | 293,760 (3, 0) | 17,610 | 0 | 90,447 | 722,798 |
| 4. + ML-KEM-768 note delivery | 89,908 (65,512) | 6,158 (22,114) | 276,335 (4,411) | 293,760 (3, 0) | 44,490 | 0 | 103,195 | 813,846 |
| 5. + recent roots, keyed nonces (contract side) | 89,908 (65,512) | 6,158 (22,114) | 279,534 (4,373) | 97,920 (1, 0) | 44,490 | 0 | 72,603 | 590,613 |

Split, Amsterdam rules, steady (ran; the proof check with the placeholder is inferred):

| Step | Intrinsic and calldata (of which ciphertexts) | Proof check (with placeholder) | Tree insertion (of which hashing) | New storage (slots, accounts) | Logs | Token or ETH transfers | Everything else | Receipt |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| 0. Original | 37,400 (14,104) | 308,870 | 808,472 (560,882) | 293,760 (3, 0) | 17,610 | 0 | 105,268 | 1,571,380 |
| 0'. Original, Groth16 check removed | 37,400 (14,104) | 93 | 808,467 (560,877) | 293,760 (3, 0) | 17,610 | 0 | 96,681 | 1,254,011 |
| 1. Keccak-256 tree and commitments | 37,388 (14,104) | 308,870 | 249,224 (1,634) | 293,760 (3, 0) | 17,610 | 0 | 100,334 | 1,007,186 |
| 2. + leanPCS check | 38,428 (14,092) | 6,158 (22,114) | 252,074 (4,484) | 293,760 (3, 0) | 17,610 | 0 | 90,410 | 698,440 |
| 4. + ML-KEM-768 note delivery | 89,920 (65,536) | 6,158 (22,114) | 252,074 (4,484) | 293,760 (3, 0) | 44,490 | 0 | 103,158 | 789,560 |
| 5. + recent roots, keyed nonces (contract side) | 89,896 (65,524) | 6,158 (22,114) | 255,273 (4,446) | 0 (0, 0) | 44,490 | 0 | 72,566 | 468,383 |

### Privacy Pools partial withdrawal, relayed

Receipt gas (ran). For the leanPCS builds the first figure is the receipt with the stub and the second replaces the stub's own gas (57 or 55) with the 16,013-gas placeholder (inferred).

| Step | Osaka, fresh | Osaka, steady | Amsterdam, fresh | Amsterdam, steady |
|---|---:|---:|---:|---:|
| 0. Original | 509,512 | 613,717 | 1,125,412 | 994,157 |
| 0'. Original, Groth16 check removed | 269,147 | 373,384 | 884,647 | 753,424 |
| 1. Keccak-256 tree and commitments | 488,169 | 460,939 | 1,103,669 | 840,979 |
| 2. + leanPCS check | 248,745 → 264,703 | 221,424 → 237,382 | 864,245 → 880,203 | 601,464 → 617,422 |
| 5. + recent roots, keyed nonces (contract side) | not runnable | not runnable | 736,616 → 752,574 | 473,835 → 489,793 |

Split, Osaka rules, fresh (ran; the proof check with the placeholder is inferred):

| Step | Intrinsic and calldata | Proof check (with placeholder) | Tree insertion (of which hashing) | New storage (slots, accounts) | Logs | Token or ETH transfers | Everything else | Receipt |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| 0. Original | 28,300 | 238,053 | 50,247 (20,829) | 110,500 (5, 1) | 5,798 | 25,478 | 51,136 | 509,512 |
| 0'. Original, Groth16 check removed | 28,300 | 0 | 50,256 (20,829) | 110,500 (5, 1) | 5,798 | 25,478 | 48,815 | 269,147 |
| 1. Keccak-256 tree and commitments | 28,288 | 238,053 | 29,265 (74) | 110,500 (5, 1) | 5,798 | 25,478 | 50,787 | 488,169 |
| 2. + leanPCS check | 29,528 | 3,026 (18,984) | 29,234 (63) | 110,500 (5, 1) | 5,798 | 25,478 | 45,181 | 248,745 |

Split, Osaka rules, steady (ran; the proof check with the placeholder is inferred):

| Step | Intrinsic and calldata | Proof check (with placeholder) | Tree insertion (of which hashing) | New storage (slots, accounts) | Logs | Token or ETH transfers | Everything else | Receipt |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| 0. Original | 28,324 | 238,053 | 203,610 (149,132) | 59,200 (2, 1) | 5,798 | 25,478 | 53,254 | 613,717 |
| 0'. Original, Groth16 check removed | 28,324 | 0 | 203,632 (149,132) | 59,200 (2, 1) | 5,798 | 25,478 | 50,952 | 373,384 |
| 1. Keccak-256 tree and commitments | 28,324 | 238,053 | 53,244 (592) | 59,200 (2, 1) | 5,798 | 25,478 | 50,842 | 460,939 |
| 2. + leanPCS check | 29,552 | 3,026 (18,984) | 53,136 (504) | 59,200 (2, 1) | 5,798 | 25,478 | 45,234 | 221,424 |

Split, Amsterdam rules, fresh (ran; the proof check with the placeholder is inferred):

| Step | Intrinsic and calldata | Proof check (with placeholder) | Tree insertion (of which hashing) | New storage (slots, accounts) | Logs | Token or ETH transfers | Everything else | Receipt |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| 0. Original | 22,300 | 238,453 | 93,647 (21,229) | 673,200 (5, 1) | 5,798 | 32,778 | 59,236 | 1,125,412 |
| 0'. Original, Groth16 check removed | 22,300 | 0 | 93,656 (21,229) | 673,200 (5, 1) | 5,798 | 32,778 | 56,915 | 884,647 |
| 1. Keccak-256 tree and commitments | 22,288 | 238,453 | 72,265 (74) | 673,200 (5, 1) | 5,798 | 32,778 | 58,887 | 1,103,669 |
| 2. + leanPCS check | 23,528 | 3,426 (19,384) | 72,234 (63) | 673,200 (5, 1) | 5,798 | 32,778 | 53,281 | 864,245 |
| 5. + recent roots, keyed nonces (contract side) | 23,528 | 3,423 (19,381) | 65,245 (63) | 575,280 (4, 1) | 5,798 | 32,778 | 30,564 | 736,616 |

Split, Amsterdam rules, steady (ran; the proof check with the placeholder is inferred):

| Step | Intrinsic and calldata | Proof check (with placeholder) | Tree insertion (of which hashing) | New storage (slots, accounts) | Logs | Token or ETH transfers | Everything else | Receipt |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| 0. Original | 22,324 | 238,453 | 254,010 (149,532) | 379,440 (2, 1) | 5,798 | 32,778 | 61,354 | 994,157 |
| 0'. Original, Groth16 check removed | 22,324 | 0 | 254,032 (149,532) | 379,440 (2, 1) | 5,798 | 32,778 | 59,052 | 753,424 |
| 1. Keccak-256 tree and commitments | 22,324 | 238,453 | 103,244 (592) | 379,440 (2, 1) | 5,798 | 32,778 | 58,942 | 840,979 |
| 2. + leanPCS check | 23,552 | 3,426 (19,384) | 103,136 (504) | 379,440 (2, 1) | 5,798 | 32,778 | 53,334 | 601,464 |
| 5. + recent roots, keyed nonces (contract side) | 23,552 | 3,423 (19,381) | 96,147 (504) | 281,520 (1, 1) | 5,798 | 32,778 | 30,617 | 473,835 |

## The Groth16 check as its own line

Two measurements of the same thing, both ran, in [`results.json`](results.json) under `groth16_line`:

- **By attribution**: every step inside RAILGUN's `Verifier.verify` and `Snark.*` (except `hashBoundParams`), with the BN254 precompile calls they make; for Privacy Pools, the call to the verifier contract and everything in it.
- **By difference**: the original build minus a build without the check (`railgun/patches/measure-groth16-removed.patch`, not published, [`privacypools/patches/measure-groth16-removed.patch`](privacypools/patches/measure-groth16-removed.patch)), same scenario.

| Operation | By attribution, Osaka and Amsterdam | By difference |
|---|---:|---:|
| RAILGUN 1x2 | 285,637 | 292,372 to 292,375 |
| RAILGUN 2x2 | 297,238 | 304,812 to 304,817 |
| RAILGUN 2x3 | 308,870 | 317,366 to 317,369 |
| Privacy Pools withdrawal | 238,053 (Osaka), 238,453 (Amsterdam) | 240,333 to 240,765 |

The difference is larger because it also catches work that solc's source map does not assign to those functions: decoding the proof out of calldata, and memory expansion that later code no longer pays when the check is gone. For RAILGUN the attribution breaks down as reading the verifying key from 30 to 34 cold storage slots (`Verifier.verify`, 67,826 to 77,132 gas with the input array), five to seven scalar multiplications (31,200 to 43,680), one pairing of four pairs (181,889) and the additions. The pairing and the multiplications are the same under both rule sets. The key's 30 to 34 cold reads alone cost 63,000 to 71,400 gas, which a key in code, as in Privacy Pools' verifier, avoids.

## Does the forum's Poseidon figure hold?

[ethresear.ch/t/25889](https://ethresear.ch/t/25889) (read): "inserting two commitments into a depth-16 tree is 17 calls to the deployed PoseidonT3 library at 29,616 gas each, which is a whopping **503,472** gas in total."

Measured here (ran), each library call with its call cost, in RAILGUN's own `insertLeaves` with the bytecode RAILGUN deploys (circomlibjs 0.1.7):

| Leaves | First leaf index | Calls | Total, Osaka | Total, Amsterdam |
|---:|---:|---:|---:|---:|
| 2 | 1 | 17 | 497,285 | 497,685 |
| 2 | 2 and 1,040 | 16 | 468,180 | 468,580 |
| 2 | 1,043 | 18 | 526,390 | 526,790 |
| 3 | 2 | 18 | 526,390 | 526,790 |
| 3 | 1,046 | 19 | 555,495 | 555,895 |

A call costs 29,105 gas, and the first one in a transaction 31,605 (Osaka) or 32,005 (Amsterdam) because the library's account is cold. **The figure holds to within 1.3 %** for its case: two leaves with 17 calls cost 497,285 gas here against 503,472. The forum's per-call figure is 511 gas higher than measured here; I could not tell where the difference comes from (the post gives no method), and it is too small to matter. The number of calls is not fixed at 17: two leaves need 16 calls when they share a parent at every level, and 17 or 18 when they do not, so in a live pool a two-output transfer spends about 470,000 to 530,000 gas on Poseidon.

## Frame transactions: estimates

No local client runs frame transactions with keyed nonces, recent roots, EIP-8288 aggregation and the leanPCS verifier together (see [What ran where](#what-ran-where)). The figures in this section are therefore **estimates**, built by [`harness/frames.py`](harness/frames.py) from three kinds of input:

- execution and state gas measured on Anvil for the ported contracts under Amsterdam rules (ran): step 4 for RAILGUN and step 2 for Privacy Pools in the wallet shape, step 5 in the pool shape;
- the EVM execution of the two protocol-defined contracts a frame transaction calls, measured on Anvil (ran): EIP-8141's expiry verifier, 51 gas; EIP-8272's validation operation, 2,515 gas for one tuple and 4,911 for two. Anvil's `SLOTNUM` is always 0, so no tuple could be older than the current slot; the measured copy of the EIP-8272 code has its `SLOTNUM` replaced by `NUMBER`, which costs the same 2 gas ([EIP-7843](https://github.com/ethereum/EIPs/blob/43e55e93efa6f3be2a1bc7a95f35ecf3306c4391/EIPS/eip-7843.md)), and still refuses a wrong root. With the 3,000-gas access a frame pays to enter a cold target, one tuple costs 5,515 gas: exactly what Nethermind mined for the same frame ([ethresear.ch/t/26223](https://ethresear.ch/t/26223), read);
- the intrinsic, data, floor, nonce, state and dependency charges of EIP-8141, EIP-8250, EIP-8037, EIP-8288 and the leanPCS draft, through [`../gas/model.py`](../gas/model.py) and [`../gas/aggregated_signature.py`](../gas/aggregated_signature.py), imported unchanged, and the same functions they use for the pool shape.

Two shapes:

- **Wallet pays.** A leanSPHINCS smart account signs and pays, and calls the pool in a `SENDER` frame. The transaction carries the signature (a 5,682-byte proof frame, or an EIP-8288 dependency when aggregated), a leanPCS echo proof frame for the pool's proof, and the wallet's `VERIFY` frame (assumed 2,300 gas: one cold read of its key hash and `HASCLAIM`). The pool keeps nullifiers and roots in its own storage, because keyed nonces belong to the sender. This is `model.gas_case` and `aggregated_signature.aggregated_case` with the measured inputs.
- **Pool pays.** The pool is the sender and pays for itself out of the shielded value, the proof is the authorization, and the nullifiers are single-use keyed nonces, with EIP-8182's frame grammar: a leanPCS echo proof frame, `expiry_verify`, `recent_root_verify` (one tuple for RAILGUN; two for Privacy Pools, the state root and the ASP root), `pool_verify` (the PIOP check with the placeholder, the digest, `hashBoundParams`, and a 1,000-gas allowance for EIP-8182's checks of frames, nonce keys and the envelope) and `pool_settle` (the rest of the measured execution).

| Operation | Scenario | Original, Osaka (ran) | Original, Amsterdam (ran) | Wallet pays, leanSPHINCS in a proof frame | Wallet pays, leanSPHINCS aggregated | Pool pays, proof authorizes |
|---|---|---:|---:|---:|---:|---:|
| Privacy Pools withdrawal | fresh | 509,512 | 1,125,412 | 1,183,472 | 985,551 | 944,391 |
| Privacy Pools withdrawal | steady | 613,717 | 994,157 | 889,712 | 722,770 | 681,610 |
| RAILGUN 1x2 | fresh | 1,077,397 | 1,383,437 | 919,104 | 776,565 | 748,242 |
| RAILGUN 1x2 | steady | 1,036,621 | 1,328,361 | 919,104 | 751,179 | 624,936 |
| RAILGUN 2x2 | fresh | 1,079,146 | 1,466,006 | 1,019,072 | 876,279 | 846,531 |
| RAILGUN 2x2 | steady | 1,133,907 | 1,513,867 | 1,019,072 | 865,096 | 737,296 |
| RAILGUN 2x3 | fresh | 1,172,035 | 1,566,095 | 1,119,424 | 935,150 | 905,402 |
| RAILGUN 2x3 | steady | 1,191,420 | 1,571,380 | 1,119,424 | 910,864 | 783,172 |

What it says:

- **Both shapes fit the public mempool's validation budget.** The pool's validation prefix (echo proof frame, expiry and recent-root frames, `pool_verify`, and the leanPCS draft's 30,000-gas `PCS_VERIFY_GAS`) uses about 66,000 to 68,000 gas of the 100,000 `MAX_VERIFY_GAS` allows; the wallet shape uses 63,000 (aggregated) or 82,000 (inline). With a Groth16 check, the smallest validation prefix for such a pool is 211,828 gas ([ethresear.ch/t/25889](https://ethresear.ch/t/25889), read).
- **A leanSPHINCS signature in the transaction makes the calldata floor bind.** At 64 gas a byte, its 5,682 bytes cost about 364,000 gas of floor, more than the transaction's execution; that is why the inline wallet column does not change between fresh and steady. Aggregation removes those bytes and saves 143,000 to 209,000 gas.
- **The pool shape is the cheapest in every case.** Against the aggregated wallet it saves 28,000 to 41,000 gas in a fresh pool: no signature dependency and no wallet frame, while keyed nonces cost about what in-contract nullifier slots cost (97,920 of state gas and about 12,100 of execution each). In steady state it saves 126,000 to 128,000 gas for RAILGUN, because recent roots no longer need a new root-history slot, and 41,000 for Privacy Pools, whose root ring already reuses slots once it has wrapped.
- **Against today's cost**, a steady RAILGUN 2x2 transfer goes from 1,133,907 gas (Osaka, ran) to an estimated 737,296 (pool pays, Glamsterdam prices) or 865,096 (aggregated wallet); a steady Privacy Pools withdrawal from 613,717 to 681,610 or 722,770. Privacy Pools ends up dearer than today because Glamsterdam's state gas makes its new slots and the recipient's new account cost 379,440 gas, against 59,200 under Osaka.

The pool-shape figures in detail (steady state):

| Part (gas) | Privacy Pools withdrawal, steady | RAILGUN 1x2, steady | RAILGUN 2x2, steady | RAILGUN 2x3, steady |
|---|---:|---:|---:|---:|
| 12,000 + 475 per frame (EIP-8141) | 14,375 | 14,375 | 14,375 | 14,375 |
| Frame data at 4 or 16 a byte, proof frame at 16 | 13,268 | 55,800 | 56,108 | 78,460 |
| Nonce keys as data (EIP-8250) | 544 | 544 | 1,088 | 1,088 |
| Keyed nonce access, 12,100 per key (EIP-8250) | 12,100 | 12,100 | 24,200 | 24,200 |
| PCS_STATEMENT_GAS, one leanPCS proof frame (leanPCS draft, provisional) | 60,000 | 60,000 | 60,000 | 60,000 |
| Echo proof frame, charged its full limit | 5,000 | 5,000 | 5,000 | 5,000 |
| expiry_verify frame (51 ran + 3,000 access) | 3,051 | 3,051 | 3,051 | 3,051 |
| recent_root_verify frame (ran + 3,000 access) | 7,911 | 5,515 | 5,515 | 5,515 |
| pool_verify: PIOP placeholder, digest, checks | 20,481 | 23,982 | 23,988 | 24,282 |
| pool_settle: the rest of the measured execution | 165,440 | 346,649 | 348,131 | 371,361 |
| Keyed nonce state gas, 97,920 per key | 97,920 | 97,920 | 195,840 | 195,840 |
| New storage in settlement (measured) | 281,520 | 0 | 0 | 0 |
| **Total** (larger of standard and floor, plus state) | **681,610** | **624,936** | **737,296** | **783,172** |
| Calldata floor, without state | 168,708 | 376,900 | 393,224 | 493,576 |
| Validation prefix against MAX_VERIFY_GAS 100,000 (with PCS_VERIFY_GAS 30,000) | 66,443 | 67,548 | 67,554 | 67,848 |

The wallet shape's inputs (steady state):

| Wallet shape input | Privacy Pools withdrawal, steady | RAILGUN 1x2, steady | RAILGUN 2x2, steady | RAILGUN 2x3, steady |
|---|---:|---:|---:|---:|
| Execution of the pool call and the wallet's VERIFY frame | 203,717 | 372,042 | 387,599 | 411,123 |
| State gas | 379,440 | 195,840 | 293,760 | 293,760 |
| Pool calldata bytes | 836 | 4,164 | 4,196 | 5,764 |
| of which zero bytes | 402 | 1,199 | 1,205 | 1,442 |
| Total, signature in a proof frame (calldata floor binds) | 889,712 | 919,104 | 1,019,072 | 1,119,424 |
| Total, signature aggregated | 722,770 | 751,179 | 865,096 | 910,864 |

Limits of these estimates, besides the drafts themselves (`PCS_STATEMENT_GAS` is marked "provisional; benchmark TBD"):

- `pool_settle` for Privacy Pools is the measured relayed withdrawal, Entrypoint included. A pool that pays for itself needs no relayer, so it would not pay the relayer's fee transfer or the Entrypoint's bookkeeping; the figure is an upper bound.
- EIP-8182's durable settlement (a `claimable` credit and a trailing claim frame) is not included. If the claim runs in the same transaction, the credit slot is created and cleared within it, EIP-8141 refills its state gas, and the extra is the regular gas of two writes and one frame (inferred, not measured).
- A RAILGUN pool that pays for itself must debit gas from a shielded ETH (or WETH) balance; the unwrapping and the fee accounting are not modelled.
- The wallet's `VERIFY` gas (2,300) and the pool's checks (1,000) are assumptions, stated in [`harness/summarize.py`](harness/summarize.py) and [`harness/frames.py`](harness/frames.py).

## What ran where

| Part | Where | Kind |
|---|---|---|
| Original contracts, every step of the port, every check | Anvil 1.10.1, Osaka and Amsterdam rules | ran |
| Step 5 (EIP-8272 root publication, contract side) | Anvil 1.10.1, Amsterdam rules only (`SLOTNUM` is undefined under Osaka) | ran |
| The leanPCS check | Nowhere here. A stub returns "valid"; its gas is replaced by the 16,013-gas placeholder | placeholder, inferred |
| The ported pools on the leanPCS repository's modified EVM | Not run. A real check needs a real proof and its PCS claims; the circuits work in [`../pools`](../pools/README.md) saved none (its logs hold counts, not the 273 bytes and the claims), and generating one means running the prover, which this work was not to do. The port calls the verifier exactly as those verifier contracts expect (`digest, root, transcript, frame index`, with the digest defined as there), so a saved proof could be replayed later with a test like `../overlay/crates/membership/evm/tests/tint_pool.rs`. Running the port there with the stub would only repeat the Anvil execution under Cancun rules, so it was not built. | not run |
| Keyed-nonce consumption, the `recent_root_verify` frame against a recent slot, frame transactions, EIP-8288 aggregation | Nowhere: estimated from measured execution and the EIP constants | estimated |
| The expiry verifier's and the EIP-8272 validation operation's EVM execution | Anvil 1.10.1, Amsterdam rules (`NUMBER` in place of `SLOTNUM` for the latter) | ran |
| Real Groth16 proofs | Not generated; dummy proofs on the BN254 generators, answer ignored | ran with a bypass |

**Is there a frame-transaction client to run?** Checked quickly (read): Nethermind master `4bcb9e30` runs EIP-8141, EIP-8250 and EIP-8272 and mined a shielded-pool withdrawal ([ethresear.ch/t/26223](https://ethresear.ch/t/26223)); it needs a .NET build, and neither the .NET SDK nor a Docker daemon is available on this machine. Ethrex runs a public "hegota-testnet" (chain 8141) with EIP-8250 ([JustaLab-co/frametx-kit](https://github.com/JustaLab-co/frametx-kit)); using it means deploying to a public network, which this work does not do. A fork of Foundry claims EIP-8141 support ([aalimsahin/foundry-eip8141](https://github.com/aalimsahin/foundry-eip8141)) without saying which version; it would need a Rust build and was not tried. None of them implements EIP-8288 or the leanPCS verifier, so none could run the full port.

## What failed, was skipped, or is uncertain

Failed and fixed along the way: a NatSpec error in the first Keccak build; forge dropping the trailing slash of a remapping to a directory named `lean-imt.sol` (worked around with a link); Anvil blocking on a full output pipe during the warm-ups (its output now goes to a file); a first measurement of the expiry verifier that took the receipt for execution although the calldata floor had set it (now read from the step trace).

Skipped: shields, deposits and unshields are not reported as rows (an unshield is run only to check balances); Privacy Pools' direct withdrawal and ragequit were not measured; nothing was run on a public network; no circuit was built and no proof generated.

Uncertain:

- **The split's boundaries.** Function attribution follows solc's source map. Inlined code can land in a neighbouring function, and memory expansion is paid by whichever step first touches new memory, so a line can move by a few thousand gas between adjacent steps without any change in that line's code (for example, the Keccak hashing share of the tree moves between about 1,400 and 4,500 gas). The totals are exact.
- **The placeholder** is the check for a Tint spend; the circuits rebuilt for these protocols give 15,753 or 16,013 gas (read), so it is within 260 gas.
- **ML-KEM layout.** One KEM ciphertext per output plus 32 bytes for the sender is one reasonable design; EIP-8182 leaves it to companion standards. Encapsulating to the sender as well would add 1,056 bytes per output.
- **Warm-up size.** The steady RAILGUN tree has about 1,040 leaves and the Privacy Pools tree 1,020. RAILGUN's cost does not depend on how full its tree is (only on the leaf position); Privacy Pools' does, through the number of hashes: each costs 18,329 gas with Poseidon and under 100 with Keccak, and a tree one level deeper adds at most one.
- **The drafts.** All the frame-transaction EIPs and the leanPCS draft are drafts; their constants (`PCS_STATEMENT_GAS`, `PCS_VERIFY_GAS`, `MAX_VERIFY_GAS`) are provisional.

## What would still need design or proof

This port shows what the contracts cost. Before anything here could protect anyone, at least the following would need design or proof:

1. **The proof system.** The leanPCS prototype's proofs are not zero knowledge ([`../pools`](../pools/README.md), and the draft's own security section); EIP-8182 lists a zero-knowledge outer PIOP as an activation requirement. The RAILGUN 2x2 and 2x3 and the Privacy Pools circuits need 2^23 rows, outside the prototype's parameters. The PIOP verifier contracts are unaudited.
2. **The self-paying entry point.** The pool's `VERIFY` code (checking the leading frames, the nonce keys against the nullifiers, the envelope binding, then `APPROVE`) is not written; it needs `TXPARAM`, `FRAMEPARAM`, `FRAMEDATALOAD` and `HASCLAIM`, which no local chain here runs, and it must stay within the mempool's rules on storage reads.
3. **Keyed nonces need the pool to be the sender.** A wallet-pays transaction cannot use them, so a pool that accepts both shapes needs both nullifier records and a way to keep them consistent.
4. **Privacy Pools' association set.** With recent roots, a withdrawal proves against any recent ASP root, not the latest one, so a removal from the set takes effect only after the window (EIP-8182 bounds it with `MAX_ROOT_AGE`). A ragequit sent by the depositor cannot see nullifiers that are keyed nonces, so either ragequits become pool transactions too, or withdrawals keep a contract record.
5. **Durable settlement** for withdrawals paid by the pool, as EIP-8182's `claimable`.
6. **Migration.** A deployed pool cannot switch its tree hash in place: existing notes sit in Poseidon trees under Groth16 circuits. Moving them needs a new tree and a migration path; EIP-8182's motivation discusses the cost of such migrations.
7. **Note delivery.** Viewing keys become ML-KEM public keys (1,184 bytes), with their own distribution, scanning cost, sender recovery and padding to a constant size; whether to keep a classical key alongside (hybrid) is open.
8. **RAILGUN's spending key** becomes a witness of the proof, so delegated proving and separate signing devices are lost unless a hash-based signature is verified inside the circuit ([`../pools`](../pools/README.md)).
9. **Domain separation** between the different Keccak-256 uses, which none of the ports adds.

## Reproduce

Needs git, Node.js and npm, and Python 3.10 or newer; network access for the clones, npm and Foundry's solc download.

```sh
ANVIL=/path/to/foundry-v1.10.1/anvil FORGE=/path/to/foundry-v1.10.1/forge \
  sh reproduce.sh "$(mktemp -d)" /tmp/ports-rerun
diff -r railgun/raw /tmp/ports-rerun/railgun/raw && diff -r privacypools/raw /tmp/ports-rerun/privacypools/raw
diff results.json /tmp/ports-rerun/results.json
```

The RAILGUN half needs the RAILGUN patches, which are not published, and the script stops without them.

[`reproduce.sh`](reproduce.sh) clones both repositories at the pinned commits, installs the npm packages and checks their integrity hashes against the upstream lockfiles, generates RAILGUN's Poseidon bytecode, builds the original and every step, runs the scenarios under both rule sets and writes `railgun/raw`, `privacypools/raw` and `results.json`.

This was done once from an empty work directory on 2026-12-14 (fresh clones, a fresh npm install and a fresh solc download; 20 minutes on this laptop). Every raw record and `results.json` came out byte for byte identical to the files here (ran: `diff -r`). The transactions are deterministic because Anvil's accounts, the warm-up sequences and the random values (seeded) are fixed; nothing in a record depends on the time.
