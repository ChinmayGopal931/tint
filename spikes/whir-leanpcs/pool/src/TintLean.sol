// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {SkewMmrWithHistory} from "skew-mmr/SkewMmrWithHistory.sol";

interface ITransfer {
    function transfer(address to, uint256 amount) external returns (bool);
}

/// Tint spike, research code (not Tint.sol): a Keccak-note pool whose spends are verified through leanPCS's generated
/// verifiers. It keeps Tint's accumulator (`SkewMmrWithHistory`, 42 deep, with its default Keccak hash) and its
/// frontier check, and computes the statements `quotient::tint` proves (`Spend::digest_preimage`). A deposit appends
/// the commitment it is given; a real pool would compute it from the asset, the amount and a partial commitment.
contract TintLean is SkewMmrWithHistory {
    uint256 internal constant ROOTS = 42;
    uint256 internal constant PROOF_BYTES = 208;

    address public immutable oneProofVerifier;
    address public immutable inputVerifier;
    address public immutable balanceVerifier;
    mapping(bytes32 => bool) public spent;

    event Committed(uint256 indexed leaf, bytes32 commitment, bytes ciphertext);
    event Nullified(bytes32 nullifier);

    error AlreadySpent();
    error UnknownFrontierRoots();
    error ProofRejected(uint256 proof);

    constructor(address oneProof, address input, address balance) SkewMmrWithHistory(ROOTS, 256) {
        oneProofVerifier = oneProof;
        inputVerifier = input;
        balanceVerifier = balance;
    }

    function deposit(bytes32 commitment) external {
        _append(commitment);
        emit Committed(mmr.count - 1, commitment, "");
    }

    /// One proof: one input against the skew-MMR, one output and one withdrawal.
    function spend(
        bytes32 nullifier,
        address policy,
        bytes32 output,
        uint128 amount,
        address asset,
        address recipient,
        uint256 histCount,
        bytes32[] calldata frontier,
        bytes calldata proof,
        bytes calldata ciphertext
    ) external {
        bytes32 root = _frontierRoot(histCount, frontier);
        _nullify(nullifier);
        bytes32 bind = keccak256(abi.encode(msg.sender, recipient));
        bytes32 y = keccak256(abi.encodePacked(nullifier, policy, output, amount, asset, bind, uint8(0)));
        _verify(oneProofVerifier, y, root, proof, 0);
        _append(output);
        emit Committed(mmr.count - 1, output, ciphertext);
        ITransfer(asset).transfer(recipient, amount);
    }

    /// Six proofs: one per input (five), and a balance proof over five outputs and two withdrawals.
    function spendSplit(
        bytes32[5] calldata nullifiers,
        address[5] calldata policies,
        bytes32[5] calldata links,
        bytes32[5] calldata outputs,
        uint128[2] calldata amounts,
        address asset,
        address[2] calldata recipients,
        uint256 histCount,
        bytes32[] calldata frontier,
        bytes calldata proofs,
        bytes calldata ciphertexts
    ) external {
        bytes32 root = _frontierRoot(histCount, frontier);
        bytes32 bind = keccak256(abi.encode(msg.sender, recipients));
        for (uint256 k; k < 5; ++k) {
            _nullify(nullifiers[k]);
            bytes32 y = keccak256(abi.encodePacked(nullifiers[k], policies[k], links[k], bind, uint8(0)));
            _verify(inputVerifier, y, root, proofs[PROOF_BYTES * k:PROOF_BYTES * (k + 1)], uint8(k));
        }
        bytes32 yb = keccak256(abi.encodePacked(links, outputs, amounts[0], amounts[1], asset, bind, uint8(0)));
        _verify(balanceVerifier, yb, bytes32(0), proofs[PROOF_BYTES * 5:PROOF_BYTES * 6], 5);
        uint256 each = ciphertexts.length / 5;
        for (uint256 k; k < 5; ++k) {
            _append(outputs[k]);
            emit Committed(mmr.count - 1, outputs[k], ciphertexts[each * k:each * (k + 1)]);
        }
        ITransfer(asset).transfer(recipients[0], amounts[0]);
        ITransfer(asset).transfer(recipients[1], amounts[1]);
    }

    /// The statement's `root`: the frontier's roots hashed in order, zero-padded to `ROOTS`, once they match history.
    function _frontierRoot(uint256 histCount, bytes32[] calldata frontier) internal view returns (bytes32) {
        if (!verifyFrontier(histCount, frontier)) revert UnknownFrontierRoots();
        return keccak256(abi.encodePacked(frontier, new bytes32[](ROOTS - frontier.length)));
    }

    function _nullify(bytes32 nullifier) internal {
        if (spent[nullifier]) revert AlreadySpent();
        spent[nullifier] = true;
        emit Nullified(nullifier);
    }

    /// Calls a leanPCS verifier with `(y, root)`, the proof, and the index of the frame holding its PCS claims.
    function _verify(address verifier, bytes32 y, bytes32 root, bytes calldata proof, uint8 frame) internal view {
        (bool ok, bytes memory out) = verifier.staticcall(abi.encodePacked(y, root, proof, frame));
        if (!ok || out.length != 32 || uint256(bytes32(out)) != 1) revert ProofRejected(frame);
    }
}
