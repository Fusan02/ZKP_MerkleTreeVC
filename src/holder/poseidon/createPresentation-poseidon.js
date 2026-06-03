import fs from "fs";
import path from "path";
import { fileURLToPath } from "url";

import { sortClaims } from "../../utils/serialize.js";
import { generateZKProof, getPoseidonMerkleProof } from "../../utils/poseidon/merkle-poseidon.js";
import { convert } from "../../utils/poseidon/hash-poseidon.js";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);


/**
 * 指定した属性だけを開示する Presentation を作成する関数.
 * 
 * 発行済み VC から credentialSubject を読み込み、MerkelTree を再構築する.
 * discloseKey で指定された属性に対応する MerkleProof を生成し、
 * 検証に必要な情報を presentation.json として保存する.
 * 
 * @param {string} discloseKey - 開示する属性名
 * @returns {{
 *  issuer: { 
 *      Ax: string, 
 *      Ay: string 
 *  },
 *  disclosedClaim: {
 *      key: string,
 *      value: string
 *  },
 *  merkleProof: Object[],
 *  publicInput: Object;
 *  issuerPublicKey: { 
 *      Ax: string, 
 *      Ay: string 
 *  },
 *  metadata: Object
 * }} 作成された Presentation
 * @throws {Error} 指定した属性が見つからない場合
 */
export async function createPresentation(discloseKey, options = {}) {
    const vcPath = options.vc ?? path.resolve(__dirname, "../../../output/holder/issued-vc.json");

    const baseDir = options.outputDir;
    const outputPath_Holder = baseDir 
        ? path.join(baseDir, "holder/presentation.json") 
        : path.resolve(__dirname, "../../../output/holder/presentation.json");
    const outputPath_Verifier = baseDir
        ? path.join(baseDir, "verifier/presentation.json") 
        : path.resolve(__dirname, "../../../output/verifier/presentation.json");

    const raw = fs.readFileSync(vcPath, "utf-8");
    const issuedVc = JSON.parse(raw);

    const sortedClaims = sortClaims(issuedVc.credentialSubject);

    const leaves = sortedClaims.map(([key, { value, salt, poseidonHash }]) => ({
        key,
        value,
        salt,
        poseidonHash,
    }));

    const leafHashes = leaves.map((item) => item.poseidonHash);

    const targetIndex = leaves.findIndex((item) => item.key === discloseKey);
    if (targetIndex === -1) {
        throw new Error(`Claim "${discloseKey}" not found.`);
    }

    const targetClaim = leaves[targetIndex];

    const merkleProof = getPoseidonMerkleProof(issuedVc.merkleTreeInfo.levels, targetIndex);
    
    const input = {
        key: convert(targetClaim.key),
        value: convert(targetClaim.value),
        salt: convert(targetClaim.salt),
        merkleProof: merkleProof.proof.map(item => item.siblingHash),
        pathIndices: merkleProof.pathIndices.map(item => item.position),
        merkleRoot: issuedVc.merkleRoot,
        issuerPubKeyX: issuedVc.issuerPublicKey.Ax,
        issuerPubKeyY: issuedVc.issuerPublicKey.Ay,
        R8x: issuedVc.signatureOnRoot.R8.R8x,
        R8y: issuedVc.signatureOnRoot.R8.R8y,
        S: issuedVc.signatureOnRoot.S
    }

    const { proof, publicSignals } = await generateZKProof(input);

    const publicInput = {
        key_BigInt: publicSignals[0],
        value_BigInt: publicSignals[1],
        issuerPubKeyX: publicSignals[2],
        issuerPubKeyY: publicSignals[3],
    };

    const presentation = {
        issuer: issuedVc.issuer,
        disclosedClaim: {
            key: targetClaim.key,
            value: targetClaim.value,
            poseidonHash: targetClaim.poseidonHash,
        },
        merkleProof: proof,
        publicInput: publicInput,
        // merkleRoot: issuedVc.merkleRoot, (merkleRoot削除)
        // signatureOnRoot: issuedVc.signatureOnRoot, (merkleRootへの署名値削除)
        issuerPublicKey: issuedVc.issuerPublicKey,
        metadata: issuedVc.metadata
    };

    fs.writeFileSync(outputPath_Holder, JSON.stringify(presentation, null, 2));
    fs.writeFileSync(outputPath_Verifier, JSON.stringify(presentation, null, 2));
    console.log("Presentation saved to:", outputPath_Holder);
    console.log("Presentation saved to:", outputPath_Verifier);
    console.log(presentation);

    return presentation;
}