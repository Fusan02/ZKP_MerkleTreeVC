import crypto from "crypto";

/**
 * 
 * @returns 
 */
export function getSalt() {
    return crypto.randomBytes(16).toString("hex");
}

export function addSalt(input) {
    return {
        ...input,
        credentialSubject: Object.fromEntries(
            Object.entries(input.credentialSubject).map(([key, value]) => [
                key,
                { 
                    value,
                    salt: getSalt() 
                }
            ])
        )
    };
}