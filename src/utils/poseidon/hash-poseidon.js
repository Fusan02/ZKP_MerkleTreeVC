import { buildPoseidon } from "circomlibjs";

let poseidonInstance = null;

/**
 * circomlibjs の Poseidon インスタンスを初期化する.
 * buildPoseidon() は非同期なため、使い回しする.
 * 
 * @returns poseidonInstance
 */
async function getPoseidon() {
    if (!poseidonInstance) {
        poseidonInstance = await buildPoseidon();
    }
    return poseidonInstance;
}

export function convert(string) {
    const element = "0x" + Buffer.from(string).toString("hex")
    return BigInt(element).toString();
}

/**
 * 文字列データをBigIntに変換し、有限体上のPoseidonハッシュ値を計算する関数。
 * 
 * 入力された3つの文字列を一度16進数を経由して巨大な整数（BigInt）の配列へパッキングし、
 * circomの回路で直接扱える10進数形式のハッシュ文字列へと変換する.
 * 
 * poseidon.F.toString() は poseidonハッシュ値を文字列へ変換するための専用メソッド.
 * 
 * @param {string} key - 属性名
 * @param {string} value - 属性値
 * @param {string} salt - ソルト値
 * @returns {string} 葉ノードの poseidon ハッシュ値
 */
export async function hashLeaf(key, value, salt) {
    const poseidon = await getPoseidon();

    const inputs = [key, value, salt].map(
        (element) => BigInt("0x" + Buffer.from(element).toString("hex"))
    );
    return poseidon.F.toString(poseidon(inputs));
}

/**
 * value が BabyJubJub 座標などの生の数値文字列の場合のリーフハッシュ計算.
 * key と salt は通常通り convert() でエンコードし、value だけ BigInt() で数値として扱う.
 *
 * @param {string} key - 属性名
 * @param {string} rawValue - 数値文字列（例: Ax, Ay の座標値）
 * @param {string} salt - ソルト値
 * @returns {string} 葉ノードの poseidon ハッシュ値
 */
export async function hashLeafWithRawValue(key, rawValue, salt) {
    const poseidon = await getPoseidon();

    const inputs = [
        BigInt("0x" + Buffer.from(key).toString("hex")),
        BigInt(rawValue),
        BigInt("0x" + Buffer.from(salt).toString("hex"))
    ];
    return poseidon.F.toString(poseidon(inputs));
}

/**
 * 左右2つのノードのハッシュ値を結合し、1つ上の階層のPoseidonハッシュ値を計算する関数.
 * 
 * @param {string} left - 左の子ノードのハッシュ値
 * @param {string} right - 右の子ノードのハッシュ値
 * @returns {string} 内部ノードの poseidon ハッシュ値
 */
export async function hashNode(left, right) {
    const poseidon = await getPoseidon();

    return poseidon.F.toString(poseidon([BigInt(left), BigInt(right)]));
}