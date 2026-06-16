# merkleTreeVC-with-zkp

## 概要

Merkle Tree を用いた選択的開示対応の Verifiable Credential (VC) システム.  
発行者・所持者・検証者の3者が次の役割を担う.

## 各主体の役割

### 発行者 (Issuer)

`data/sample-credential.json` に記述されたクレデンシャルデータをもとに VC を発行する。

1. `credentialSubject` の各属性をソートしてハッシュ化し、葉ノードとする
2. 葉ノードから Merkle Tree を構築する
3. 発行者の秘密鍵で Merkle Root に署名する
4. 発行した VC（Merkle Root・署名・公開鍵を含む）を `output/issuer/` および `output/holder/` に保存する

### 所持者 (Holder)

発行済み VC の中から、検証者に見せたい属性だけを選んで Presentation を作成する。

1. 発行済み VC を読み込み、Merkle Tree を再構築する
2. 開示したい属性（例：`studentId`）を指定し、その Merkle Proof を生成する
3. 開示属性・Merkle Proof・Merkle Root・署名情報を含む Presentation を `output/verifier/` に保存する

> 未開示の属性はハッシュ値としてのみ Proof に含まれるが、未開示属性由来の情報を検証者は学んでしまう.

### 検証者 (Verifier)

所持者から受け取った Presentation を検証し、開示属性の正当性を確認する。

1. 開示属性のハッシュ値と Merkle Proof から Merkle Root を再計算し、提示された Root と一致するか確認する（**Merkle Proof 検証**）
2. Merkle Root に対する発行者の署名が正しいかを発行者公開鍵で確認する（**署名検証**）
3. 両方の検証が通れば `verified: true` として結果を `output/verifier/verify-result.json` に保存する

---

## 保持者がZKPで検証者に証明する内容

以下の3点をゼロ知識証明（Groth16）で同時に証明する。
検証者が受け取る公開情報は `(key, value, issuerPubKeyX, issuerPubKeyY, challenge)` のみ。

| 証明内容                                                                  | 対応回路          | 秘匿される情報                |
| ------------------------------------------------------------------------- | ----------------- | ----------------------------- |
| 開示属性 `(key, value)` が発行済み Merkle Tree の葉に含まれる             | `MerkleProof`     | MerkleRoot・MerkleProof・salt |
| その Merkle Root が発行者の秘密鍵で署名されている                         | `IssuerSignature` | MerkleRoot・署名値            |
| VCに組み込まれた公開鍵に対応する秘密鍵で challenge に署名できる（本人性） | `ChallengeVerify` | 保持者公開鍵 (Ax, Ay)         |

> 保持者の公開鍵は Poseidon ハッシュ `Poseidon(Ax, Ay)` としてのみ VC に格納され、
> Ax・Ay 自体は ZKP の秘密入力となるため検証者には開示されない。

---

## パッケージのインストール

```bash
npm install
```

## Circom回路のコンパイル & Setup

ゼロ知識証明回路のコンパイルとセットアップを最初に行い、ゼロ知識証明の準備をする.

```bash
./setup/use-poseidon.sh
```

## 実行方法

### Poseidon + ZKP デモ

各ロールを個別に実行する。スクリプトは `src/demo/poseidon/` に置かれているため、先にそのディレクトリへ移動する。

```bash
cd src/demo/poseidon
```

#### Step 0：発行者（Issuer） の鍵生成

発行者は１つの主体を前提としている。Root署名や信頼元の情報として発行者の鍵ペアを生成する。

```bash
cd setup
./generatekey.sh
cd ..
```

#### Step 1：発行者（Issuer）

```bash
node runDemo-poseidon.js \
  --role issuer \
  --credential ../../../data/sample-credential.json \
  --outputDir output
```

#### Step 2：所持者（Holder）

```bash
node runDemo-poseidon.js \
  --role holder \
  --vc output/holder/issued-vc.json \
  --disclose studentId \
  --outputDir output \
  --challenge 1234
```

#### Step 3：検証者（Verifier）

```bash
node runDemo-poseidon.js \
  --role verifier \
  --presentation output/verifier/presentation.json \
  --outputDir output
```

> 各ロールは独立して実行できる。ただし Step 1 → 2 → 3 の順に実行すること。

#### roleに何も指定しない場合

disclose key が studentId として全フローが実行される.

---

### 従来方式の MerkleTree 検証フロー MerkleProof, MerkleRoot など補助情報を全て渡した検証DEMO

各ロールを個別に実行する。スクリプトは `src/demo/merkleOnly` に置かれているため、先にそのディレクトリへ移動する。

```bash
cd src/demo/merkleOnly
```

#### Step 0：発行者（Issuer） の鍵生成

```bash
cd setup
./generatekey.sh
cd ..
```

#### Step 1：発行者（Issuer）

```bash
node runDemo.js \
  --role issuer \
  --credential ../../../data/sample-credential.json \
  --outputDir output
```

#### Step 2：所持者（Holder）

```bash
node runDemo.js \
  --role holder \
  --vc output/holder/issued-vc.json \
  --disclose studentId \
  --outputDir output \
  --challenge 1234
```

#### Step 3：検証者（Verifier）

```bash
node runDemo.js \
  --role verifier \
  --presentation output/verifier/presentation.json \
  --outputDir output
```

> 各ロールは独立して実行できる。ただし Step 1 → 2 → 3 の順に実行すること。

#### roleに何も指定しない場合

disclose key が studentId として全フローが実行される.

---

## 留意事項

マークルツリーの作成では、葉の要素数は２の累乗のみ作成可能である。  
circom 回路側でツリーの深さ（depth）と構造が固定されており、葉数が2の累乗でなければ回路と一致しないという制約があるため。
