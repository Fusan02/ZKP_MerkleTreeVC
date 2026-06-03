import crypto from "crypto";
import { buildEddsa } from "circomlibjs";

let eddsaInstance = null;

/**
 * circomlibjs の EdDSA インスタンスを初期化する.
 * buildEddsa() は非同期なため、使い回しする.
 */
async function getEddsa() {
    if (!eddsaInstance) {
        eddsaInstance = await buildEddsa();
    }
    return eddsaInstance;
}

/**
 * EdDSA-Poseidon 用の鍵ペアを生成する.
 *
 * privateKey は 32 bytes の乱数。
 * publicKey は BabyJubJub 上の点 [Ax, Ay]。
 * @returns {{ privateKey: string, publicKey: {string, string} }} EdDSA用の公開鍵と秘密鍵
 */
export async function generateKeyPair() {
    const eddsa = await getEddsa();

    // 32byte秘密鍵
    const privateKeyBuffer = crypto.randomBytes(32);

    // 公開鍵 [Ax, Ay]
    const publicKey = eddsa.prv2pub(privateKeyBuffer);

    return {
        privateKey: privateKeyBuffer.toString("hex"),
        publicKey: {
            Ax: eddsa.F.toString(publicKey[0]),
            Ay: eddsa.F.toString(publicKey[1])
        }
    };
}

/**
 * EdDSA-Poseidon で署名する.
 *
 * @param {string | bigint | number} message - 署名対象.
 * @param {string} privateKeyHex - 16進数形式の32byte秘密鍵.
 * @returns {{R8x: string, R8y: string, S: string}} 署名値.
 */
export async function signMessage(message, privateKeyHex) {
    const eddsa = await getEddsa();

    const privateKeyBuffer = Buffer.from(privateKeyHex, "hex");

    // Poseidon EdDSA のメッセージは field element として扱う.
    const msg = eddsa.F.e(BigInt(message));

    const signature = eddsa.signPoseidon(privateKeyBuffer, msg);

    return {
        R8: {
            R8x: eddsa.F.toString(signature.R8[0]), 
            R8y: eddsa.F.toString(signature.R8[1])
        },
        S: signature.S.toString()
    }
}

/**
 * EdDSA-Poseidon 署名を検証する.
 *
 * @param {string | bigint | number} message - 検証対象.
 * @param {{R8x: string, R8y: string, S: string}} signature - 署名値.
 * @param {{Ax: string, Ay: string}} publicKey - 公開鍵.
 * @returns {boolean} 署名が正しいかどうか.
 */
export async function verifySignature(message, signature, publicKey) {
    const eddsa = await getEddsa();

    const msg = eddsa.F.e(BigInt(message));

    const sig = {
        R8: [
            eddsa.F.e(BigInt(signature.R8.R8x)),
            eddsa.F.e(BigInt(signature.R8.R8y))
        ],
        S: BigInt(signature.S)
    };

    const pubKey = [
        eddsa.F.e(BigInt(publicKey.Ax)),
        eddsa.F.e(BigInt(publicKey.Ay))
    ];

    return eddsa.verifyPoseidon(msg, sig, pubKey);
}