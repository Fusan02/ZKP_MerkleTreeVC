import crypto from "crypto";

/**
 * 署名用の公開鍵・秘密鍵のペアを生成する関数.
 * 
 * @returns {{ publicKey: string, privateKey: string }} PEM形式の公開鍵と秘密鍵
 */
export function generateKeyPair() {
    const { publicKey, privateKey } = crypto.generateKeyPairSync("ec", {
        namedCurve: "prime256v1",
        publicKeyEncoding: {
            type: "spki",
            format: "pem"
        },
        privateKeyEncoding: {
            type: "pkcs8",
            format: "pem"
        }
    });

    return {publicKey, privateKey}
}

/**
 * 秘密鍵を用いてメッセージに署名する関数.
 * 
 * @param {string} message - 署名対象のメッセージ
 * @param {string} privateKey - PEM形式の秘密鍵
 * @returns {string} 16進数形式の署名値
 */
export function signMessage(message, privateKey) {
    // sha256 アルゴリズムを使って署名すると宣言（Sign インスタンス）.
    const Sign = crypto.createSign("SHA256");
    // 署名したいメッセージを読み込ませる.
    Sign.update(message);
    // データはここまでと宣言する.
    Sign.end();
    // 秘密鍵を使って計算し、結果を16新数（hex）で返す.
    return Sign.sign(privateKey, "hex");
}

/**
 * 公開鍵を用いて署名を検証する関数.
 * 
 * @param {string} message - 検証対象のメッセージ
 * @param {string} signature - 16進数形式の署名値
 * @param {string} publicKey - PEM形式の公開鍵
 * @returns {boolean} 署名が正しければ true, 正しくなければ false
 */
export function verifySignature(message, signature, publicKey) {
    const Verify = crypto.createVerify("SHA256");
    Verify.update(message);
    Verify.end();
    return Verify.verify(publicKey, signature, "hex");
}