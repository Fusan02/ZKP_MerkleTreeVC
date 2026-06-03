import { hashNode } from "./hash-poseidon.js";

import * as snarkjs from "snarkjs";
import fs from "fs";
import path from "path";
import { fileURLToPath } from "url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const root = path.resolve(__dirname, "../../../");

/**
 * 葉ノードの配列から MerkleTree を構築する関数.
 * 
 * @param {string[]} leaves - 葉ノードのハッシュ値の配列
 * @returns {{ levels: string[][], root: string }} MerkleTree の各階層とルートハッシュ値
 * @throws {Error} leaves が空配列の場合
 */
export async function buildPoseidonMerkleTree(leaves) {
    if (leaves.length === 0) {
        throw new Error("Leaves must not be empty.");
    }

    const levels = [];
    levels.push(leaves);

    let currentLevel = leaves;

    while (currentLevel.length > 1) {
        const nextLevel = [];
        
        for (let i = 0; i < currentLevel.length; i += 2) {
            const left = currentLevel[i];
            //  右側に要素がない場合（葉の数が奇数）自分自身を右隣に複製し組み合わせる.
            const right = i + 1 < currentLevel.length ? currentLevel[i + 1] : currentLevel[i];
            nextLevel.push(await hashNode(left, right));
        }
        
        // levels に次層のハッシュ値を格納する.
        levels.push(nextLevel);
        currentLevel = nextLevel;
    }

    return {
        levels,
        root: levels[levels.length - 1][0]
    }
}

/**
 * 新たに追加　
 */
export async function generateZKProof(input) {
    const { proof, publicSignals } = await snarkjs.groth16.fullProve(
        input,
        path.join(root, "circuits/build/circuit_js/circuit.wasm"),
        path.join(root, "setup/keys/poseidon/circuit_final.zkey")
    );
    return { proof, publicSignals };
}

export async function verifyZKProof(proof, publicSignals, verificationKeyPath) {
    const vKeyRaw = fs.readFileSync(verificationKeyPath, "utf-8");
    const vKey = JSON.parse(vKeyRaw);
    const isValid = await snarkjs.groth16.verify(vKey, publicSignals, proof);
    return isValid;
}


/**
 * 指定した葉ノードに対する Merkle Proof を生成する関数.
 * 
 * @param {string[][]} levels - MerkleTree の各階層
 * @param {number} leafIndex - 証明対象となる葉ノードのインデックス
 * @returns {{ siblingHash: string, position: string }[]} Merkle Proof
 */
export function getPoseidonMerkleProof(levels, leafIndex) {
    const proof = [];
    const pathIndices = [];
    let index = leafIndex;

    for (let level = 0; level < levels.length - 1; level++) {
        const currentLevel = levels[level];
        const isRightNode = index % 2 === 1;
        const siblingIndex = isRightNode ? index - 1 : index + 1;

        const siblingHash = 
            // 右側に要素がない場合、自身のコピーを組み合わせているため自身のindexを参照する.
            siblingIndex < currentLevel.length
                ? currentLevel[siblingIndex]
                : currentLevel[index];

        proof.push({
            siblingHash,
        });
        pathIndices.push({
            position: isRightNode ? "1" : "0" 
        })

        index = Math.floor(index / 2);
    }

    return {
        proof,
        pathIndices
    };
}

// /**
//  * Merkle Proof を検証し、葉ノードが期待するルートに含まれるか確認する関数.
//  * 
//  * @param {string} leafHash - 検証対象の葉ノードのハッシュ値
//  * @param {{ siblingHash: string, position: string }[]} proof - Merkle Proof
//  * @param {string} expectedRoot - 期待される Merkle Root
//  * @returns {boolean} 検証に成功すれば true, 失敗すれば false
//  */
// export async function verifyPoseidonMerkleProof(leafHash, proof, expectedRoot) {
//     let currentHash = leafHash;

//     const poseidon = await getPoseidon();

//     for (const step of proof) {
//         if (step.position === "left") {
//             currentHash = hashNode(poseidon, step.siblingHash, currentHash);
//         } else {
//             currentHash = hashNode(poseidon, currentHash, step.siblingHash);
//         }
//     }

//     return currentHash === expectedRoot;
// }