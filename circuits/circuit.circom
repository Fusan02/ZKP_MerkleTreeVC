// 回路の最終形

pragma circom 2.0.0;

include "./merkleProof-poseidon.circom";     // MerkleProof テンプレートをinclude
include "./issuerSignature-poseidon.circom"; // IssuerSignature テンプレートをinclude
include "./challengeVerify.circom";          // challengeVerify テンプレートをinclude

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
    signal input element_R8x;
    signal input element_R8y;
    signal input element_S;

    // Challenge の入力
    // Public inputs
    signal input challenge;
    // Private inputs
    signal input holderPubKey_key;
    signal input holderPubKey_poseidon_value;
    signal input holderPubKey_salt;
    signal input holderPubKey_merkleProof[depth];
    signal input holderPubKey_pathIndices[depth];
    signal input holderPubKeyX;
    signal input holderPubKeyY;
    signal input challenge_R8x;
    signal input challenge_R8y;
    signal input challenge_S;

    // MerkleProof, IssuerSignature, Challenge の共通入力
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
    sig.R8x <== element_R8x;
    sig.R8y <== element_R8y;
    sig.S <== element_S;
    sig.issuerPubKeyX <== issuerPubKeyX;
    sig.issuerPubKeyY <== issuerPubKeyY;

    // ChallengeVerify コンポーネント
    component chalVeri = ChallengeVerify(depth);
    chalVeri.holderPubKey_key <== holderPubKey_key;
    chalVeri.holderPubKey_poseidon_value <== holderPubKey_poseidon_value;
    chalVeri.holderPubKey_salt <== holderPubKey_salt;
    chalVeri.holderPubKey_merkleProof <== holderPubKey_merkleProof;
    chalVeri.holderPubKey_pathIndices <== holderPubKey_pathIndices;    
    chalVeri.merkleRoot <== merkleRoot;
    chalVeri.holderPubKeyX <== holderPubKeyX;
    chalVeri.holderPubKeyY <== holderPubKeyY;
    chalVeri.challenge_R8x <== challenge_R8x;
    chalVeri.challenge_R8y <== challenge_R8y;
    chalVeri.challenge_S <== challenge_S;
    chalVeri.challenge <== challenge;
}

component main {public [key, value, issuerPubKeyX, issuerPubKeyY, challenge]} = ProofPresentaion(3);