// 引数定義ファイル

// parseArgs に「どんな引数を受け付けるか」を教える.
export const CLI_OPTIONS = {
    role:                     { type: "string" },
    outputDir:                { type: "string" },  // 共通: 出力先上書き
    credential:               { type: "string" },  // issuer用: 入力 credential ファイル
    issuerKeyPath:            { type: "string" },  // issuer用: 入力 issuer 鍵のファイル
    vc:                       { type: "string" },  // holder用: 入力 VC ファイル
    disclose:                 { type: "string" },  // holder用: 開示属性名
    holderKeyPath:            { type: "string" },  // holder用: holder 鍵のファイル
    challenge:                { type: "string" },  // holder用: 検証側からのチャレンジデータ
    presentation:             { type: "string" },  // verifier用: 入力 presentation ファイル
    verificationKeyPath:      { type: "string" },  // verifier用: 入力 ZKP回路の検証鍵ファイル
};

// ロールごとに「どの引数が必須か」を定義.
export const REQUIRED_ARGS = {
    issuer:   ["credential", "outputDir", "issuerKeyPath"],
    holder:   ["vc", "disclose", "outputDir", "challenge", "holderKeyPath"],
    verifier: ["presentation", "outputDir"],
};