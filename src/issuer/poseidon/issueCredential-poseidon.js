import fs from "fs";
import path from "path";
import { fileURLToPath } from "url";

import { sortClaims } from "../../utils/serialize.js";
import { hashLeaf } from "../../utils/poseidon/hash-poseidon.js";
import { generateKeyPair, signMessage } from "../../utils/poseidon/sign-posedion.js";
import { addSalt } from "../../utils/salt.js";
import { buildPoseidonMerkleTree } from "../../utils/poseidon/merkle-poseidon.js";

/**
 * どのフォルダからプログラムを実行しても現在のファイルから相対的に位置を特定するためのファイルパス変数.
 */
const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

/**
 * サンプルの credential から MerkleTree 型 VC を発行する.
 * 
 * credentialSubject の各属性をソートして葉ノードに変換し、
 * MerkleTree を構築した後、Issuer の秘密鍵で MerkleRoot に署名する.
 * 発行した VC と Issuer の鍵ペアは output ディレクトリに保存される.
 * 
 * 検証側が issuerPublicKey を事前に知っていることとして、
 * 発行者の信頼は issuerPublickKey によるものとする.
 * 
 * @returns {{
 *  issuer: { 
 *      Ax: string, 
 *      Ay: string 
 *  },
 *  credentialSubject: Object,
 *  merkleRoot: string,
 *  signatureOnRoot: { 
 *      R8: {
 *          R8x: string,
 *          R8y: string 
 *      }, 
 *      S: string 
 *  },
 *  issuerPublicKey: { 
 *      Ax: string, 
 *      Ay: string 
 *  },
 *  metadata: Object,
 *  merkleTreeInfo: Object
 * }} 発行された MerkleTree 型 VC
 */
export async function issueCredential(options = {}) {
    const credentialPath = options.credential ?? path.resolve(__dirname, "../../../data/sample-credential.json");

    const baseDir = options.outputDir;
    const outputPath_Data = baseDir 
        ? path.join(baseDir, "data/addSaltCredentail.json") 
        : path.resolve(__dirname, "../../../output/data/addSaltCredentail.json");
    const outputPath_Issuer = baseDir 
        ? path.join(baseDir, "issuer/issued-vc.json") 
        : path.resolve(__dirname, "../../../output/issuer/issued-vc.json");
    const outputPath_Holder = baseDir 
        ? path.join(baseDir, "holder/issued-vc.json") 
        : path.resolve(__dirname, "../../../output/holder/issued-vc.json");
    const keyPath = baseDir 
        ? path.join(baseDir, "issuer/issuer-keypair.json") 
        : path.resolve(__dirname, "../../../output/issuer/issuer-keypair.json");    

    const raw = fs.readFileSync(credentialPath, "utf-8");
    const credential = JSON.parse(raw);
    const addSaltCredential = addSalt(credential);

    const sortedClaims = sortClaims(addSaltCredential.credentialSubject);

    const leaves = await Promise.all(
        sortedClaims.map(async ([key, { value, salt }]) => ({
            key,
            value,
            salt,
            leafHash: await hashLeaf(key, value, salt)
        }))
    );

    const credentialSubjectEntries = await Promise.all(
        Object.entries(addSaltCredential.credentialSubject).map(async ([key, { value, salt }]) => [
            key,
            {
                value,
                salt,
                poseidonHash: await hashLeaf(key, value, salt)
            }
        ])
    );
    const credentialSubject = Object.fromEntries(credentialSubjectEntries);
    
    const leafHashes = leaves.map((item) => item.leafHash);
    const merkleTree = await buildPoseidonMerkleTree(leafHashes);
    const treeDepth = Math.ceil(Math.log2(leafHashes.length))

    // 発行者の秘密鍵・公開鍵
    const { publicKey, privateKey } = await generateKeyPair();
    // 発行者の秘密鍵で root に署名
    const signatureOnRoot = await signMessage(merkleTree.root, privateKey);

    const issuedVc = {
        issuer: publicKey,
        credentialSubject: credentialSubject,
        merkleRoot: merkleTree.root,
        signatureOnRoot,
        issuerPublicKey: publicKey,
        metadata: {
            hashAlgorithm: "poseidon",
            leafEncoding: "poseidon(key:value:salt)",
            signatureAlgorithm: "EdDSA-Poseidon",
            curve: "BabyJubJub",
            treeDepth: treeDepth,
            zkpSystem: "Groth16",
            provingCurve: "BN254",
            vcType: "MerkleTreeVC",
        },
        // 確認用データ
        merkleTreeInfo: {
            sortedClaims: sortedClaims.map(([key, { value, salt }], index) => ({
                index,
                key,
                value,
                salt,
                leafHash: leaves[index].leafHash
            })),
            levels: merkleTree.levels
        }
    };

    fs.writeFileSync(outputPath_Data, JSON.stringify(addSaltCredential, null, 2));
    fs.writeFileSync(outputPath_Issuer, JSON.stringify(issuedVc, null, 2));
    fs.writeFileSync(outputPath_Holder, JSON.stringify(issuedVc, null, 2));
    fs.writeFileSync(keyPath, JSON.stringify({ publicKey, privateKey }, null, 2));

    console.log("addSaltCredential saved to:", outputPath_Data);
    console.log("Issued VC saved to:", outputPath_Issuer);
    console.log("Issued VC saved to:", outputPath_Holder);
    console.log("Isuuer keypair saved to", keyPath);

    return issuedVc;
}