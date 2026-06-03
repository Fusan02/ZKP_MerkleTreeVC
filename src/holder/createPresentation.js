import fs from "fs";
import path from "path";
import { fileURLToPath } from "url";

import { sortClaims } from "../utils/serialize.js";
import { hashLeaf } from "../utils/hash.js";
import { buildMerkleTree, getMerkleProof } from "../utils/merkle.js";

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
 *  issuer: string,
 *  disclosedClaim: {
 *      key: string,
 *      value: string
 *  },
 *  merkleProof: Object[],
 *  merkleRoot: string,
 *  signatureOnRoot: string,
 *  issuerPublicKey: string,
 *  metadata: Object
 * }} 作成された Presentation
 * @throws {Error} 指定した属性が見つからない場合
 */
export function createPresentation(discloseKey) {
    const vcPath = path.resolve(__dirname, "../../output/holder/issued-vc.json");
    const outputPath_Holder = path.resolve(__dirname, "../../output/holder/presentation.json");
    const outputPath_Verifier = path.resolve(__dirname, "../../output/verifier/presentation.json");

    const raw = fs.readFileSync(vcPath, "utf-8");
    const issuedVc = JSON.parse(raw);

    const sortedClaims = sortClaims(issuedVc.credentialSubject);
    const leaves = sortedClaims.map(([key, { value, salt }]) => ({
        key,
        value,
        salt,
        leafHash: hashLeaf(key, value, salt)
    }));

    const leafHashes = leaves.map((item) => item.leafHash);
    const merkleTree = buildMerkleTree(leafHashes);

    const targetIndex = leaves.findIndex((item) => item.key === discloseKey);

    if (targetIndex === -1) {
        throw new Error(`Claim "${discloseKey}" not found.`);
    }

    const targetClaim = leaves[targetIndex];
    const proof = getMerkleProof(merkleTree.levels, targetIndex);

    const presentation = {
        issuer: issuedVc.issuer,
        disclosedClaim: {
            key: targetClaim.key,
            value: targetClaim.value,
            salt: targetClaim.salt
        },
        merkleProof: proof,
        merkleRoot: issuedVc.merkleRoot,
        signatureOnRoot: issuedVc.signatureOnRoot,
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