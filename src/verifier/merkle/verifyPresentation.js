import fs from "fs";
import path from "path";
import { fileURLToPath } from "url";

import { hashLeaf } from "../../utils/hash.js";
import { verifyMerkleProof } from "../../utils/merkle.js";
import { verifySignature } from "../../utils/sign.js";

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
export function verifyPresentation(options = {}) {
    const presentationPath = options.presentation ?? path.resolve(__dirname, "../../demo/merkleOnly/output/verifier/presentation.json");

    const baseDir = options.outputDir;
    const outputPath = baseDir 
        ? path.join(baseDir, "verifier/verify-result.json")
        : path.resolve(__dirname, "../../demo/merkleOnly/output/verifier/verify-result.json");

    const raw = fs.readFileSync(presentationPath, "utf-8");
    const presentation = JSON.parse(raw);

    // 開示属性に関する証明
    const leafHash = hashLeaf(
        presentation.disclosedClaim.key,
        presentation.disclosedClaim.value,
        presentation.disclosedClaim.salt
    );
    
    const hashValid = () => {
        if(leafHash === presentation.disclosedClaim.leafHash) {
            return true;
        }
        return false;
    };

    const merkleValid = verifyMerkleProof(
        presentation.disclosedClaim.leafHash,
        presentation.merkleProof,
        presentation.merkleRoot
    );

    const signatureValid = verifySignature(
        presentation.merkleRoot,
        presentation.signatureOnRoot,
        presentation.issuerPublicKey
    );


    // 保持者公開鍵 & challenge に関する証明
    const pubKey_leafHash = hashLeaf(
        presentation.holderPublicKeyClaim.key,
        presentation.holderPublicKeyClaim.value,
        presentation.holderPublicKeyClaim.salt
    );
    
    const pubKey_hashValid = () => {
        if(pubKey_leafHash === presentation.holderPublicKeyClaim.leafHash) {
            return true;
        }
        return false;
    };

    const pubKey_merkleValid = verifyMerkleProof(
        presentation.holderPublicKeyClaim.leafHash,
        presentation.pubKey_merkleProof,
        presentation.merkleRoot
    )

    const challengeSignatureValid = verifySignature(
        presentation.challenge,
        presentation.signatureOnChallenge,
        presentation.holderPublicKeyClaim.value,
    )

    const result = {
        disclosedClaim: presentation.disclosedClaim,
        hashValid: hashValid() ? true : false,
        merkleValid,
        signatureValid,
        attribute_verified: hashValid() && merkleValid && signatureValid,
        holderPublicKeyClaim: presentation.holderPublicKeyClaim,
        pubKey_hashValid: pubKey_hashValid() ? true : false,
        pubKey_merkleValid,
        challengeSignatureValid,
        challenge_verified: pubKey_hashValid() && pubKey_merkleValid && challengeSignatureValid,
        verified: hashValid() && merkleValid && signatureValid && pubKey_hashValid() && pubKey_merkleValid && challengeSignatureValid
    };

    fs.writeFileSync(outputPath, JSON.stringify(result, null, 2));
    console.log("Verification result saved to:", outputPath);
    console.log(result);

    return result;
}