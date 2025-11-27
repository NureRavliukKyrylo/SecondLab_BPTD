import { useEffect, useState } from "react";
import { getPublicKey } from "../api/getPublicKey";
import { loginRequest } from "../api/login";
import { generateClientKeyPair } from "../../../shared/helpers/rsa/generateKeys";
import { encryptWithPublicKey } from "../../../shared/helpers/rsa/encrypt";
import { decryptWithPrivateKey } from "../../../shared/helpers/rsa/decrypt";

export const useLogin = () => {
  const [serverPublicKey, setServerPublicKey] = useState<string | null>(null);
  const [clientPrivateKey, setClientPrivateKey] = useState<string | null>(null);
  const [clientPublicKey, setClientPublicKey] = useState<string | null>(null);
  const [isLoading, setIsLoading] = useState(false);

  useEffect(() => {
    const { publicKey, privateKey } = generateClientKeyPair();

    setClientPrivateKey(privateKey);
    setClientPublicKey(publicKey);

    getPublicKey().then((res) => {
      setServerPublicKey(res.publicKey);
    });
    console.log(publicKey);
    console.log(privateKey);
  }, []);

  const login = async (email: string, password: string) => {
    if (!serverPublicKey || !clientPublicKey || !clientPrivateKey) {
      throw new Error("Keys are not ready");
    }

    setIsLoading(true);
    try {
      const encryptedEmail = encryptWithPublicKey(serverPublicKey, email);
      const encryptedPassword = encryptWithPublicKey(serverPublicKey, password);

      const response = await loginRequest({
        email: encryptedEmail,
        password: encryptedPassword,
        clientPublicKey,
      });

      if (response) {
        const decrypted = decryptWithPrivateKey(
          clientPrivateKey,
          response.encrypted
        );
        return JSON.parse(decrypted);
      }

      return response;
    } finally {
      setIsLoading(false);
    }
  };

  return { login, serverPublicKey, isLoading };
};
