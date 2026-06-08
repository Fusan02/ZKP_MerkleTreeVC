echo "Creating credential of the holder by the issuer"
node runDemo.js \
    --role issuer \
    --credential ../../../data/sample-credential.json \
    --outputDir output
    # --key keypath を入力できるよう修正

echo "Generate the presentation of the selected attribute"
node runDemo.js \
    --role holder \
    --vc output/holder/issued-vc.json \
    --disclose "publicKey" \
    --outputDir output
    # --key ここに　keypath を入力　

echo "Verify the attribute presentation"
node runDemo.js \
    --role verifier \
    --presentation output/verifier/presentation.json \
    --outputDir output