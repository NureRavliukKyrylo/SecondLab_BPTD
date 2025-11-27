import forge from "node-forge";

export const encryptWithPublicKey = (
  publicKeyPem: string,
  data: string
): string => {
  const publicKey = forge.pki.publicKeyFromPem(publicKeyPem);
  const encrypted = publicKey.encrypt(data, "RSA-OAEP");

  return forge.util.encode64(encrypted);
};
