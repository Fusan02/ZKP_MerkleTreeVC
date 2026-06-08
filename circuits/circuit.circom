// 回路の最終形

pragma circom 2.0.0;

include "./merkleProof-poseidon.circom";     // MerkleProof テンプレートをinclude
include "./issuerSignature-poseidon.circom"; // IssuerSignature テンプレートをinclude

template ProofPresentaion(depth) {
    // MerkleProof の入力
    // Public inputs
    signal input key;
    signal input value;
    // Private inputs
    signal input salt;
    signal input merkleProof[depth];
    signal input pathIndices[depth];

    // IssuerSignature の入力
    // Public inputs
    signal input issuerPubKeyX;
    signal input issuerPubKeyY;
    // Private inputs
    signal input R8x;
    signal input R8y;
    signal input S;

    // MerkleProof と IssuerSignature 共通の入力
    // Private inputs
    signal input merkleRoot;

    // MerkleProof コンポーネント
    component merkle = MerkleProof(depth);
    merkle.key <== key;
    merkle.value <== value;
    merkle.salt <== salt;
    merkle.merkleProof <== merkleProof;
    merkle.pathIndices <== pathIndices;
    merkle.merkleRoot <== merkleRoot;

    // IssuerSignature コンポーネント
    component sig = IssuerSignature();
    sig.merkleRoot <== merkleRoot;
    sig.R8x <== R8x;
    sig.R8y <== R8y;
    sig.S <== S;
    sig.issuerPubKeyX <== issuerPubKeyX;
    sig.issuerPubKeyY <== issuerPubKeyY;
}

component main {public [key, value, issuerPubKeyX, issuerPubKeyY]} = ProofPresentaion(3);