import forge from "node-forge";

export const decryptWithPrivateKey = (
  privateKeyPem: string,
  encrypted: string
): string => {
  const privateKey = forge.pki.privateKeyFromPem(privateKeyPem);

  const decoded = forge.util.decode64(encrypted);

  const decrypted = privateKey.decrypt(decoded, "RSA-OAEP", {
    md: forge.md.sha256.create(),
    mgf1: {
      md: forge.md.sha256.create(),
    },
  });

  return decrypted;
};
