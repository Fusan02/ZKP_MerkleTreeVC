// Challenge検証を行う本人性確認のための回路. EdDSA Poseidon署名方式を使用.

// circuits/challenge.circom
pragma circom 2.0.0;

include "./merkleProof-poseidon.circom";     // MerkleProof テンプレートをinclude
include "../node_modules/circomlib/circuits/poseidon.circom";
include "../node_modules/circomlib/circuits/eddsaposeidon.circom";

template ChallengeVerify(depth) {
    // Private inputs
    signal input holderPubKey_key;
    signal input holderPubKey_poseidon_value;
    signal input holderPubKey_salt;
    signal input holderPubKey_merkleProof[depth];
    signal input holderPubKey_pathIndices[depth];
    signal input merkleRoot;
    signal input holderPubKeyX;
    signal input holderPubKeyY;
    signal input challenge_R8x;
    signal input challenge_R8y;
    signal input challenge_S;
    // Public inputs  
    signal input challenge;

    // holderPubKey_poseidon_value が holderPubKeyX, Y から作られたものかの検証
    component pubKeyHash = Poseidon(2);
    pubKeyHash.inputs[0] <== holderPubKeyX;
    pubKeyHash.inputs[1] <== holderPubKeyY;

    holderPubKey_poseidon_value === pubKeyHash.out; 


    // challenge に対する署名値の検証
    component sigVerifier = EdDSAPoseidonVerifier();

    sigVerifier.enabled <== 1;

    sigVerifier.Ax <== holderPubKeyX;
    sigVerifier.Ay <== holderPubKeyY;

    sigVerifier.R8x <== challenge_R8x;
    sigVerifier.R8y <== challenge_R8y;
    sigVerifier.S <== challenge_S;

    // holder は challenge に署名しているかの制約
    sigVerifier.M <== challenge;


    // MerkleProof コンポーネント
    // holderPubKey が merkleRoot に含まれているものかの検証
    component merkle = MerkleProof(depth);
    merkle.key <== holderPubKey_key;
    merkle.value <== holderPubKey_poseidon_value;
    merkle.salt <== holderPubKey_salt;
    merkle.merkleProof <== holderPubKey_merkleProof;
    merkle.pathIndices <== holderPubKey_pathIndices;
    merkle.merkleRoot <== merkleRoot;
}