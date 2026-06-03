# 必要ディレクトリがなければ作成
mkdir -p output/data
mkdir -p output/issuer
mkdir -p output/holder
mkdir -p output/verifier

echo "Creating credential of the holder by the issuer"
node runDemo-poseidon.js \
    --role issuer \
    --credential sample-credential.json \
    --outputDir output

echo "Generate the presentation of the selected attribute"
node runDemo-poseidon.js \
    --role holder \
    --vc output/holder/issued-vc.json \
    --disclose "studentId" \
    --outputDir output

echo "Verify the attribute presentation"
node runDemo-poseidon.js \
    --role verifier \
    --presentation output/verifier/presentation.json \
    --outputDir output