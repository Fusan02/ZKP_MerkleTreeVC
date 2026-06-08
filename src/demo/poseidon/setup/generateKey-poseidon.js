import fs from "fs";
import path from "path";
import { fileURLToPath } from "url";
import { generateKeyPair } from "../../../utils/poseidon/sign-posedion.js";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const keyPath_Issuer = path.resolve(__dirname, "keys/issuerKey.json");

const { publicKey: publicKey_Issuer, privateKey: privateKey_Issuer } = await generateKeyPair();

fs.writeFileSync(keyPath_Issuer, JSON.stringify({ publicKey: publicKey_Issuer, privateKey: privateKey_Issuer }, null, 2));

console.log("Issuer keypair saved to:", keyPath_Issuer);

