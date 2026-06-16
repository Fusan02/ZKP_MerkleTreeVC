import fs from "fs";
import path from "path";
import { fileURLToPath } from "url";

import { sortClaims } from "../../utils/serialize.js";
import { hashLeaf } from "../../utils/hash.js";
import { signMessage } from "../../utils/sign.js";
import { buildMerkleTree, getMerkleProof } from "../../utils/merkle.js";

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
export function createPresentation(discloseKey, options = {}) {
    const vcPath = options.vc ?? path.resolve(__dirname, "../../demo/merkleOnly/output/holder/issued-vc.json");

    const challengeData = String(options.challenge ?? 1234);

    const holderKeyPath = options.holderKeyPath ?? path.resolve(__dirname, "../../demo/merkleOnly/output/holder/holderKeyPair.json"); 

    const baseDir = options.outputDir;
    const outputPath_Holder = baseDir
        ? path.join(baseDir, "holder/presentation.json")
        : path.resolve(__dirname, "../../demo/merkleOnly/output/holder/presentation.json");
    const outputPath_Verifier = baseDir
        ? path.join(baseDir, "verifier/presentation.json") 
        : path.resolve(__dirname, "../../demo/merkleOnly/output/verifier/presentation.json");

    const raw = fs.readFileSync(vcPath, "utf-8");
    const issuedVc = JSON.parse(raw);

    const leaves = issuedVc.merkleTreeInfo.sortedClaims;

    const leafHashes = leaves.map((item) => item.leafHash);
    const merkleTree = buildMerkleTree(leafHashes);

    // 証明対象の属性情報を取得
    const targetClaim = leaves.find((item) => item.key === discloseKey);
    // 証明対象の merkleProof を取得
    const merkleProof = getMerkleProof(merkleTree.levels, targetClaim.index);
    
    // 保持者公開鍵を取得
    const pubKeyClaim = leaves.find((item) => item.key === "publicKey");
    // 保持者公開鍵の merkleProof を取得
    const pubKey_merkleProof = getMerkleProof(merkleTree.levels, pubKeyClaim.index);

    // 保持者の鍵情報をjsonデータから読み込み
    const holderKeyPair = JSON.parse(fs.readFileSync(holderKeyPath, "utf-8"));

    // challenge に秘密鍵で署名
    const signatureOnChallenge = signMessage(challengeData, holderKeyPair.privateKey_holder);

    const presentation = {
        issuer: issuedVc.issuer,
        disclosedClaim: {
            key: targetClaim.key,
            value: targetClaim.value,
            salt: targetClaim.salt,
            leafHash: targetClaim.leafHash
        },
        merkleProof: merkleProof,
        pubKey_merkleProof: pubKey_merkleProof,
        merkleRoot: issuedVc.merkleRoot,
        signatureOnRoot: issuedVc.signatureOnRoot,
        issuerPublicKey: issuedVc.issuerPublicKey,
        challenge: challengeData,
        signatureOnChallenge: signatureOnChallenge,
        holderPublicKeyClaim: {
            key: pubKeyClaim.key,
            value: pubKeyClaim.value,
            salt: pubKeyClaim.salt,
            leafHash: pubKeyClaim.leafHash
        },
        metadata: issuedVc.metadata
    };

    fs.writeFileSync(outputPath_Holder, JSON.stringify(presentation, null, 2));
    fs.writeFileSync(outputPath_Verifier, JSON.stringify(presentation, null, 2));
    console.log("Presentation saved to:", outputPath_Holder);
    console.log("Presentation saved to:", outputPath_Verifier);
    console.log(presentation);

    return presentation;
}