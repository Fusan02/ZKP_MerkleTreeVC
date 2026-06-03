# setup/use-poseidon.sh の例
#!/bin/bash

# 1. 必要ディレクトリを作成
mkdir -p circuits/build
mkdir -p setup/keys/poseidon

# 2. 対応する circom 回路をコンパイル
circom circuits/circuit.circom --r1cs --wasm --sym -o circuits/build/

# 3. Groth16 セットアップ
snarkjs groth16 setup circuits/build/circuit.r1cs setup/ptau/pot14_final.ptau setup/keys/poseidon/circuit_final.zkey
snarkjs zkey export verificationkey setup/keys/poseidon/circuit_final.zkey setup/keys/poseidon/verification_key.json

echo "Compiled and finished setup to use Poseidon circuits"