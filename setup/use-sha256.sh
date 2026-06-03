# setup/use-sha256.sh の例
#!/bin/bash

# 1. hash.js を sha256 版に切り替え
cp src/utils/hash-sha256.js src/utils/hash.js

# 2. 対応する circom 回路をコンパイル
circom circuits/merkleProof-sha256.circom --r1cs --wasm --sym -o circuits/build/

# 3. Groth16 セットアップ
snarkjs groth16 setup circuits/build/merkleProof.r1cs setup/ptau/pot14_final.ptau setup/keys/sha256/merkleProof.zkey
snarkjs zkey export verificationkey setup/keys/sha256/merkleProof.zkey setup/keys/sha256/verification_key.json

echo "Switched to sha256"