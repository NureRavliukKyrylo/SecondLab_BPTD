import forge from "node-forge";

export interface ClientKeyPair {
  publicKey: string;
  privateKey: string;
}

export const generateClientKeyPair = (): ClientKeyPair => {
  const keypair = forge.pki.rsa.generateKeyPair({
    bits: 2048,
    e: 0x10001,
  });

  const publicKeyPem = forge.pki.publicKeyToPem(keypair.publicKey);
  const privateKeyPem = forge.pki.privateKeyToPem(keypair.privateKey);

  return {
    publicKey: publicKeyPem,
    privateKey: privateKeyPem,
  };
};
