import { axiosClient } from "../../../shared/api";
import { type PublicKeyResponse } from "../types/AuthTypes";

export const getPublicKey = async (): Promise<PublicKeyResponse> => {
  const response = await axiosClient.get<PublicKeyResponse>("/pubkey");
  return response.data;
};
