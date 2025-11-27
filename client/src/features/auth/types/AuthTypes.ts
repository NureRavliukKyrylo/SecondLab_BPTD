export interface PublicKeyResponse {
  publicKey: string;
}

export interface LoginRequestData {
  email: string;
  password: string;
  clientPublicKey: string;
}

export interface LoginResponse {
  encrypted: string;
}
