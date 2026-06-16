echo "Verify the attribute presentation"
node ../runDemo-poseidon.js \
    --role verifier \
    --presentation ../output/verifier/presentation.json \
    --outputDir ../output \
    --verificationKeyPath ../../../../setup/keys/poseidon/verification_key.json