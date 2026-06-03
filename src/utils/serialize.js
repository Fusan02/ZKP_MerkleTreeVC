/**
 * 属性オブジェクトを [key, value] の配列に変換し、キー名の辞書順で昇順ソートして返す関数.
 * MerkleTree の leaf 順序を固定するために使用. 
 * root値が変わらないようにするため.
 * 
 * @param {Object.<string, string>} claimsObj - 属性名をkey、属性値をvalueとして持つオブジェクト
 * @returns  {Array<[string, string]>} キー名でソートされた [key, value] ペアの配列
 */

export function sortClaims(claimsObj) {
    return Object.entries(claimsObj).sort(([a], [b]) => a.localeCompare(b));
}