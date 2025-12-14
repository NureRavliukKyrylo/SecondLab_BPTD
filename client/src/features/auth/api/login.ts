import { axiosClient } from "../../../shared/api/axiosClient";
import { type LoginRequestData, type LoginResponse } from "../types/AuthTypes";

export const loginRequest = async (
  data: LoginRequestData
): Promise<LoginResponse> => {
  const response = await axiosClient.post<LoginResponse>("/login", data);
  return response.data;
};
