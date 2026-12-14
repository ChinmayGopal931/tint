"""circomlib's Poseidon over the BN254 scalar field (the reference algorithm of circomlibjs 0.1.7), to recompute the
original contracts' Merkle roots off chain. Constants are read from circomlibjs's own poseidon_constants.json."""
import json
import os

P = 21888242871839275222246405745257275088548364400416034343698204186575808495617
ROUNDS_F = 8
ROUNDS_P = [56, 57, 56, 60, 60, 63, 64, 63]
_CONST = {}


def _constants(node_modules):
    if not _CONST:
        with open(os.path.join(node_modules, "circomlibjs", "src", "poseidon_constants.json")) as f:
            raw = json.load(f)
        _CONST["C"] = [[int(x, 16) for x in row] for row in raw["C"]]
        _CONST["M"] = [[[int(x, 16) for x in r] for r in m] for m in raw["M"]]
    return _CONST["C"], _CONST["M"]


def poseidon(inputs, node_modules):
    c, m = _constants(node_modules)
    t = len(inputs) + 1
    cc, mm = c[t - 2], m[t - 2]
    state = [0] + [x % P for x in inputs]
    rounds = ROUNDS_F + ROUNDS_P[t - 2]
    for r in range(rounds):
        state = [(s + cc[r * t + i]) % P for i, s in enumerate(state)]
        full = r < ROUNDS_F // 2 or r >= ROUNDS_F // 2 + ROUNDS_P[t - 2]
        if full:
            state = [pow(s, 5, P) for s in state]
        else:
            state[0] = pow(state[0], 5, P)
        state = [sum(mm[i][j] * state[j] for j in range(t)) % P for i in range(t)]
    return state[0]
