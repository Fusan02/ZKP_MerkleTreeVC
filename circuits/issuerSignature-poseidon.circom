// MerkleRoot署名の検証を行う回路. EdDSA Poseidon署名方式を使用.

// circuits/merkleProof-poseidon.circom
pragma circom 2.0.0;

include "../node_modules/circomlib/circuits/poseidon.circom";
include "../node_modules/circomlib/circuits/eddsaposeidon.circom";

template IssuerSignature() {
    // Private inputs
    signal input merkleRoot;
    signal input R8x;
    signal input R8y;
    signal input S;
    
    // Public inputs  
    signal input issuerPubKeyX;
    signal input issuerPubKeyY;

    component sigVerifier = EdDSAPoseidonVerifier();

    sigVerifier.enabled <== 1;

    sigVerifier.Ax <== issuerPubKeyX;
    sigVerifier.Ay <== issuerPubKeyY;

    sigVerifier.R8x <== R8x;
    sigVerifier.R8y <== R8y;
    sigVerifier.S <== S;

    // Issuer は merkleRoot に署名しているかの制約
    sigVerifier.M <==　merkleRoot;
}