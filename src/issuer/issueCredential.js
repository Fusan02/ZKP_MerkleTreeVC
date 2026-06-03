import fs from "fs";
import path from "path";
import { fileURLToPath } from "url";

import { sortClaims } from "../utils/serialize.js";
import { hashLeaf } from "../utils/hash.js";
import { buildMerkleTree } from "../utils/merkle.js";
import { generateKeyPair, signMessage } from "../utils/sign.js";
import { addSalt } from "../utils/salt.js";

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
 *  issuer: string,
 *  credentialSubject: Object,
 *  merkleRoot: string,
 *  signatureOnRoot: string,
 *  issuerPublickKey: string,  
 *  metadata: Object,
 *  debug: Object
 * }} 発行された MerkleTree 型 VC
 */
export function issueCredential() {
    const inputPath = path.resolve(__dirname, "../../data/sample-credential.json")
    const outputPath_Data = path.resolve(__dirname, "../../output/data/addSaltCredentail.json");
    const outputPath_Issuer = path.resolve(__dirname, "../../output/issuer/issued-vc.json");
    const outputPath_Holder = path.resolve(__dirname, "../../output/holder/issued-vc.json");
    const keyPath = path.resolve(__dirname, "../../output/issuer/issuer-keypair.json");    

    const raw = fs.readFileSync(inputPath, "utf-8");
    const credential = JSON.parse(raw);
    const addSaltCredential = addSalt(credential);

    const sortedClaims = sortClaims(addSaltCredential.credentialSubject);

    const leaves = sortedClaims.map(([key, { value, salt }]) => ({
        key,
        value,
        salt,
        leafHash: hashLeaf(key, value, salt)  // 項目（葉）をハッシュ化
    }));


    const leafHashes = leaves.map((item) => item.leafHash);
    const merkleTree = buildMerkleTree(leafHashes);

    // 発行者の秘密鍵・公開鍵
    const { publicKey, privateKey } = generateKeyPair();
    // 発行者の秘密鍵で root に署名
    const signatureOnRoot = signMessage(merkleTree.root, privateKey);

    const issuedVc = {
        issuer: publicKey,
        credentialSubject: addSaltCredential.credentialSubject,
        merkleRoot: merkleTree.root,
        signatureOnRoot,
        issuerPublicKey: publicKey,
        metadata: {
            hashAlgorithm: "sha256",
            leafEncoding: "sha256(key:value:salt)"
        },
        // 確認用データ
        debug: {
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