// 引数定義ファイル

// parseArgs に「どんな引数を受け付けるか」を教える.
export const CLI_OPTIONS = {
    role:         { type: "string" },
    outputDir:    { type: "string" },  // 共通: 出力先上書き
    credential:   { type: "string" },  // issuer用: 入力 credential ファイル
    vc:           { type: "string" },  // holder用: 入力 VC ファイル
    presentation: { type: "string" },  // verifier用: 入力 presentation ファイル
    disclose:     { type: "string" },  // holder用: 開示属性名
};

// ロールごとに「どの引数が必須か」を定義.
export const REQUIRED_ARGS = {
    issuer:   ["credential", "outputDir"],
    holder:   ["vc", "disclose", "outputDir"],
    verifier: ["presentation", "outputDir"],
};