import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import "./index.scss";
import { LoginForm } from "./pages/auth/LoginForm";

createRoot(document.getElementById("root")!).render(
  <StrictMode>
    <LoginForm />
  </StrictMode>
);
