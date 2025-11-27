import axios from "axios";

export const axiosClient = axios.create({
  baseURL: "https://your-server.com/api",
  withCredentials: true,
});
