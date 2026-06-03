import crypto from "crypto";

/**
 * 入力データの SHA-256 ハッシュ値を計算する.
 * 
 * @param {string} data - ハッシュ化する入力データ
 * @returns {string} 16進数形式の SHA-256 ハッシュ値
 */
export function sha256(data) {
    return crypto.createHash("sha256").update(data).digest("hex");
}

/**
 * MerkleTree の葉ノードのハッシュ値を計算する.
 * key:value の形を1つの属性として扱い、葉ノードに変換する.
 * 
 * @param {string} key - 属性名
 * @param {string} value - 属性値
 * @param {string} salt - ソルト値
 * @returns {string} 葉ノードのハッシュ値
 */
export function hashLeaf(key, value, salt) {
    return sha256(`${key}:${value}:${salt}`);
}

/**
 * MerkleTree の内部ノードのハッシュ値を計算する.
 * 左右の子ノードのハッシュ値を結合して親ノードのハッシュ値を作る.
 * 
 * @param {string} left - 左の子ノードのハッシュ値
 * @param {string} right - 右の子ノードのハッシュ値
 * @returns {string} 内部ノードのハッシュ値
 */
export function hashNode(left, right) {
    return sha256(`${left}|${right}`);
}