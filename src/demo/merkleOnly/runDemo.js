import fs from "fs";
import path from "path";
import { fileURLToPath } from "url";

import { issueCredential } from "../../issuer/merkle/issueCredential.js";
import { createPresentation } from "../../holder/merkle/createPresentation.js";
import { verifyPresentation } from "../../verifier/merkle/verifyPresentation.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));

// output ディレクトリが存在しなければ作成
const outputBase = path.resolve(__dirname, "output");
for (const dir of ["data", "issuer", "holder", "verifier"]) {
    fs.mkdirSync(path.join(outputBase, dir), { recursive: true });
}

/**
 * Merkle Tree 型 VC の一連の処理を実行する Demo 関数.
 *
 * createPresentation の引数に開示属性を指定する.
 *
 * @returns {void}
 */
function main() {
    console.log("=== Step 1: Issue Credential ===");
    issueCredential();

    console.log("\n=== Step 2: Create Presentation ===");
    createPresentation("studentId");

    console.log("\n=== Step 3: Verify Presentation ===");
    verifyPresentation();
}

/* ============================================================== */
import { parseArgs } from "node:util";
import { CLI_OPTIONS, REQUIRED_ARGS } from "../../cli/options.js";

// ① 引数をパース (node と スクリプト名（最初の２つ）を除いた部分を対象)
const { values } = parseArgs({
    args: process.argv.slice(2),
    options: CLI_OPTIONS,
});

// ② --role がない場合は全フローを実行
if (!values.role) {
    console.log("roleが指定されていないため、全フローを実行します.")
    main();
    process.exit(0);
}

// ③ --role がある場合：必須引数チェック → 対応関数を呼ぶ
const required = REQUIRED_ARGS[values.role];
if (!required) {
    console.error(`Error: 不明な role "${values.role}" です。issuer / holder / verifier を指定してください。`);
    process.exit(1);
}

for (const arg of required) {
    if (!values[arg]) {
        console.error(`Error: --role ${values.role} には --${arg} が必須です`);
        process.exit(1);
    }
}

// ④ ロール別に実行
if (values.role === "issuer") {
    issueCredential({ 
        credential: values.credential,
        outputDir: values.outputDir,
    });
} else if (values.role === "holder") {
    createPresentation(
        values.disclose,
        { 
            vc: values.vc,
            outputDir: values.outputDir,
        }
    );
} else if (values.role === "verifier") {
    verifyPresentation({
        presentation: values.presentation,
        outputDir: values.outputDir, 
    });
}