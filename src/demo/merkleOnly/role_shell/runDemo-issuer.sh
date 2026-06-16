echo "Creating credential of the holder by the issuer"
node ../runDemo.js \
    --role issuer \
    --credential ../../../../data/sample-credential.json \
    --outputDir ../output \
    --issuerKeyPath ../setup/keys/issuerKey.json