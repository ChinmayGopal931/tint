// Writes RAILGUN's PoseidonT3 and PoseidonT4 library bytecode (circomlibjs's generated contracts, as RAILGUN's own
// deploy task uses) and a few reference hashes, as JSON on standard output.
// Usage: node poseidon_artifacts.mjs <path to node_modules containing circomlibjs 0.1.7>
import fs from "fs";
import path from "path";
import { pathToFileURL } from "url";

const modules = process.argv[2];
const pkg = JSON.parse(fs.readFileSync(path.join(modules, "circomlibjs", "package.json"), "utf8"));
if (pkg.version !== "0.1.7") throw new Error(`circomlibjs ${pkg.version}, expected 0.1.7`);
const lib = await import(pathToFileURL(path.join(modules, "circomlibjs", "main.js")).href);

const poseidon = await lib.buildPoseidonReference();
const F = poseidon.F;
const vectors = [];
for (const inputs of [[1n, 2n], [3n, 4n, 5n], [0n, 0n]]) {
  vectors.push({ inputs: inputs.map(String), out: F.toObject(poseidon(inputs)).toString() });
}
console.log(JSON.stringify({
  circomlibjs: pkg.version,
  PoseidonT3: lib.poseidonContract.createCode(2),
  PoseidonT4: lib.poseidonContract.createCode(3),
  vectors,
}));
