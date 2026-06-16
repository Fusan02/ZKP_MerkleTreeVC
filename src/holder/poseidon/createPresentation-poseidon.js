import fs from "fs";
import path from "path";
import { fileURLToPath } from "url";

import { generateZKProof, getPoseidonMerkleProof } from "../../utils/poseidon/merkle-poseidon.js";
import { convert } from "../../utils/poseidon/hash-poseidon.js";
import { signMessage } from "../../utils/poseidon/sign-posedion.js";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);


/**
 * 指定した属性だけを開示する Presentation を作成する関数.
 * 
 * 発行済み VC から credentialSubject を読み込み、MerkelTree を再構築する.
 * discloseKey で指定された属性に対応する ZKP Proof を生成し、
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
    const vcPath = options.vc ?? path.resolve(__dirname, "../../demo/poseidon/output/holder/issued-vc.json");

    const challengeData = options.challenge ?? 1234;

    const baseDir = options.outputDir;
    const holderKeyPath = baseDir
        ? path.join(baseDir, "holder/holderKeyPair.json") 
        : path.resolve(__dirname, "../../demo/poseidon/output/holder/holderKeyPair.json"); 
    const outputPath_Holder = baseDir 
        ? path.join(baseDir, "holder/presentation.json") 
        : path.resolve(__dirname, "../../demo/poseidon/output/holder/presentation.json");
    const outputPath_Verifier = baseDir
        ? path.join(baseDir, "verifier/presentation.json") 
        : path.resolve(__dirname, "../../demo/poseidon/output/verifier/presentation.json");

    const raw = fs.readFileSync(vcPath, "utf-8");
    const issuedVc = JSON.parse(raw);

    const leaves = issuedVc.merkleTreeInfo.sortedClaims;
    
    // 証明対象の属性情報を取得
    const targetClaim = leaves.find((item) => item.key === discloseKey);
    // 証明対象属性の merkleProof を取得
    const merkleProof = getPoseidonMerkleProof(issuedVc.merkleTreeInfo.levels, targetClaim.index);

    // 保持者公開鍵情報を取得
    const pubKeyClaim = leaves.find((item) => item.key ==="publicKey");
    // 保持者公開鍵の merkleProof を取得
    const pubKey_merkleProof = getPoseidonMerkleProof(issuedVc.merkleTreeInfo.levels, pubKeyClaim.index);

    // 保持者公開鍵情報をjsonデータから読み込み
    const holderKeyPair = JSON.parse(fs.readFileSync(holderKeyPath, "utf-8"));

    // challenge に秘密鍵で署名
    const signatureOnChallenge = await signMessage(challengeData, holderKeyPair.privateKey_holder);
    
    const input = {
        key: convert(targetClaim.key),
        value: convert(targetClaim.value),
        salt: convert(targetClaim.salt),
        merkleProof: merkleProof.proof.map(item => item.siblingHash),
        pathIndices: merkleProof.pathIndices.map(item => item.position),
        issuerPubKeyX: issuedVc.issuerPublicKey.Ax,
        issuerPubKeyY: issuedVc.issuerPublicKey.Ay,
        element_R8x: issuedVc.signatureOnRoot.R8.R8x,
        element_R8y: issuedVc.signatureOnRoot.R8.R8y,
        element_S: issuedVc.signatureOnRoot.S,
        challenge: challengeData,
        holderPubKey_key: convert(pubKeyClaim.key),
        holderPubKey_poseidon_value: pubKeyClaim.value,
        holderPubKey_salt: convert(pubKeyClaim.salt),
        holderPubKey_merkleProof : pubKey_merkleProof.proof.map(item => item.siblingHash),
        holderPubKey_pathIndices : pubKey_merkleProof.pathIndices.map(item => item.position),
        holderPubKeyX : holderKeyPair.publicKey_holder.Ax,
        holderPubKeyY : holderKeyPair.publicKey_holder.Ay,
        challenge_R8x : signatureOnChallenge.R8.R8x,
        challenge_R8y : signatureOnChallenge.R8.R8y,
        challenge_S : signatureOnChallenge.S,
        merkleRoot: issuedVc.merkleRoot,
    }

    const { proof, publicSignals } = await generateZKProof(input);

    const publicInput = {
        key_BigInt: publicSignals[0],
        value_BigInt: publicSignals[1],
        issuerPubKeyX: publicSignals[2],
        issuerPubKeyY: publicSignals[3],
        challenge: publicSignals[4],
    };

    const presentation = {
        issuer: issuedVc.issuer,
        disclosedClaim: {
            key: targetClaim.key,
            value: targetClaim.value,
        },
        proof: proof,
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