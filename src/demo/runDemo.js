import fs from "fs";
import path from "path";
import { fileURLToPath } from "url";

import { issueCredential } from "../issuer/issueCredential.js";
import { createPresentation } from "../holder/createPresentation.js";
import { verifyPresentation } from "../verifier/verifyPresentation.js";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

/**
 * ディレクトリ dirs が存在しなければ作成、あれば無視する関数,
 */
function ensureOutputDirs() {
    const dirs = ["data", "holder", "issuer", "verifier"].map(
        (dir) => path.resolve(__dirname, "../../output", dir)
    );
    for (const dir of dirs) {
        fs.mkdirSync(dir, { recursive: true });
    }
}

/**
 * Merkle Tree 型 VC の一連の処理を実行するでも関数.
 *
 * 1. Issuer が Credential を発行する.
 * 2. Holder が指定属性だけを開示する Presentation を作成する.
 * 3. Verifier が Presentation を検証する.
 *
 * createPresentation の引数に開示属性を指定する.
 *
 * @returns {void}
 */
function main() {
    ensureOutputDirs();

    console.log("=== Step 1: Issue Credential ===");
    issueCredential();

    console.log("\n=== Step 2: Create Presentation ===");
    createPresentation("studentId");

    console.log("\n=== Step 3: Verify Presentation ===");
    verifyPresentation();
}

main();