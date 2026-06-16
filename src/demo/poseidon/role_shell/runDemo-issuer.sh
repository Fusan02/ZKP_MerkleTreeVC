echo "Creating credential of the holder by the issuer"
node ../runDemo-poseidon.js \
    --role issuer \
    --credential ../../../../data/sample-credential.json \
    --outputDir ../output \
    --issuerKeyPath ../setup/keys/issuerKey.json