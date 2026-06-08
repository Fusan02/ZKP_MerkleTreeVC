echo "Generate the presentation of the selected attribute"
node ../runDemo-poseidon.js \
    --role holder \
    --vc ../output/holder/issued-vc.json \
    --disclose "graduationDate" \
    --outputDir ../output