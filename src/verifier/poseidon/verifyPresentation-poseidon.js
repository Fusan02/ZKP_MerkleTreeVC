import fs from "fs";
import path from "path";
import { fileURLToPath } from "url";

import { verifySignature } from "../../utils/sign.js";
import { verifyZKProof } from "../../utils/poseidon/merkle-poseidon.js";
import { convert } from "../../utils/poseidon/hash-poseidon.js";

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
 *      bigIntValid: boolean,
 *      zkValid,: boolean,
 *      signatureValid: boolean,
 *      verified: boolean
 * }} 検証結果
 */
export async function verifyPresentation(options = {}) {
    const presentationPath = options.presentation ?? path.resolve(__dirname, "../../../output/verifier/presentation.json");

    const baseDir = options.outputDir;
    const outputPath = baseDir
        ? path.join(baseDir, "verifier/verify-result.json")
        : path.resolve(__dirname, "../../../output/verifier/verify-result.json");
    const verificationKeyPath = path.resolve(__dirname, "../../../setup/keys/poseidon/verification_key.json")

    const raw = fs.readFileSync(presentationPath, "utf-8");
    const presentation = JSON.parse(raw);

    // publicInput を公開値のみの配列に変換
    const publicInputArray = Object.values(presentation.publicInput);

    // 回路入力値のBigIntが開示対象のkeyとvalueによるものかの検証
    const bigIntValid = () => {
        if (presentation.publicInput.key_BigInt === convert(presentation.disclosedClaim.key) 
            && presentation.publicInput.value_BigInt === convert(presentation.disclosedClaim.value))
        {
            return true;
        } else {
            return false;
        }
    }

    const zkValid = await verifyZKProof(
        presentation.merkleProof,
        publicInputArray,
        verificationKeyPath
    );

    // 署名値検証は回路に含めたため不要（署名値の秘匿）
    // const signatureValid = verifySignature(
    //     presentation.merkleRoot,
    //     presentation.signatureOnRoot,
    //     presentation.issuerPublicKey
    // );

    const result = {
        disclosedClaim: presentation.disclosedClaim,
        bigIntValid: bigIntValid() ? true : false,
        zkValid,
        // signatureValid,
        verified: bigIntValid() && zkValid
    };

    fs.writeFileSync(outputPath, JSON.stringify(result, null, 2));
    console.log("Verification result saved to:", outputPath);
    console.log(result);

    return result;
}