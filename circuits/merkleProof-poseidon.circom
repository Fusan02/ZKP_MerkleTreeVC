// Poseidonハッシュを使ったMerkleTreeVCにおける、MerkleProof証明を行う回路

// circuits/merkleProof-poseidon.circom
pragma circom 2.0.0;

include "../node_modules/circomlib/circuits/poseidon.circom";

template MerkleProof(depth) {
    // Private inputs
    signal input salt;
    signal input merkleProof[depth];
    signal input pathIndices[depth];
    signal input merkleRoot;
    
    // Public inputs  
    signal input key;
    signal input value;
    
    // Compute leaf hash: Poseidon(key, value, salt)
    component leafHasher = Poseidon(3);
    leafHasher.inputs[0] <== key;
    leafHasher.inputs[1] <== value;
    leafHasher.inputs[2] <== salt;
    var currentHash = leafHasher.out;
    
    // ループ前に全ての hasher を宣言
    component hashers[depth];
    for (var i = 0; i < depth; i++) {
        hashers[i] = Poseidon(2);
    }
    
    // Verify Merkle path
    for (var i = 0; i < depth; i++) {
        // 兄弟ハッシュの位置は pathIndices[i] == 0 なら右, 1 なら左
        hashers[i].inputs[0] <== currentHash + pathIndices[i] * (merkleProof[i] - currentHash);
        hashers[i].inputs[1] <== merkleProof[i] + pathIndices[i] * (currentHash - merkleProof[i]);
        
        currentHash = hashers[i].out;
    }
    
    // 入力Root値が計算したRoot値と一致するかの制約
    currentHash === merkleRoot;
}