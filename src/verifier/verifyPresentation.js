import fs from "fs";
import path from "path";
import { fileURLToPath } from "url";

import { hashLeaf } from "../utils/hash.js";
import { verifyMerkleProof } from "../utils/merkle.js";
import { verifySignature } from "../utils/sign.js";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

/**
 * Presentation を検証する.
 * 
 * presentation.json から "開示属性・MerkleProof・MerkleRoot・署名情報" を読み込み、
 * 開示属性が MerkleRoot に含まれるか、また MerkleRoot の署名が正しいかを検証する.
 * 検証結果は output/verify-result.json に保存される.
 * 
 * @returns {{
 *      disclosedClaim: Object,
 *      merkleValid: boolean,
 *      signatureValid: boolean,
 *      verified: boolean
 * }} 検証結果
 */
export function verifyPresentation() {
    const presentationPath = path.resolve(__dirname, "../../output/verifier/presentation.json");
    const outputPath = path.resolve(__dirname, "../../output/verifier/verify-result.json");

    const raw = fs.readFileSync(presentationPath, "utf-8");
    const presentation = JSON.parse(raw);

    const leafHash = hashLeaf(
        presentation.disclosedClaim.key,
        presentation.disclosedClaim.value,
        presentation.disclosedClaim.salt
    );

    const merkleValid = verifyMerkleProof(
        leafHash,
        presentation.merkleProof,
        presentation.merkleRoot
    );

    const signatureValid = verifySignature(
        presentation.merkleRoot,
        presentation.signatureOnRoot,
        presentation.issuerPublicKey
    );

    const result = {
        disclosedClaim: presentation.disclosedClaim,
        merkleValid,
        signatureValid,
        verified: merkleValid && signatureValid
    };

    fs.writeFileSync(outputPath, JSON.stringify(result, null, 2));
    console.log("Verification result saved to:", outputPath);
    console.log(result);

    return result;
}