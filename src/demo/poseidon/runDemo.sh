echo "Creating credential of the holder by the issuer"
node runDemo-poseidon.js \
    --role issuer \
    --credential ../../../data/sample-credential.json \
    --outputDir output \
    --keyPath setup/keys/issuerKey.json 

echo "Generate the presentation of the selected attribute"
node runDemo-poseidon.js \
    --role holder \
    --vc output/holder/issued-vc.json \
    --disclose "enrollmentDate" \
    --outputDir output \
    --challenge 1234

echo "Verify the attribute presentation"
node runDemo-poseidon.js \
    --role verifier \
    --presentation output/verifier/presentation.json \
    --outputDir output \
    --verificationKeyPath ../../../setup/keys/verification_key.json