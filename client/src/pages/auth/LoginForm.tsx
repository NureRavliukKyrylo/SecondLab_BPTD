import { useState } from "react";
import { useLogin } from "../../features/auth/model/useLogin";
import styles from "./LoginForm.module.scss";

export const LoginForm = () => {
  const { login, serverPublicKey, isLoading } = useLogin();

  const [email, setEmail] = useState<string>("");
  const [password, setPassword] = useState<string>("");
  const [result, setResult] = useState<string>("");

  const handleSubmit = async () => {
    try {
      const result = await login(email, password);
      setResult(result);
      console.log("Login success:", result);
    } catch (err) {
      console.error("Login error:", err);
    }
  };

  return (
    <div className={styles.container}>
      <div className={styles.card}>
        <h1 className={styles.title}>Login</h1>

        {!serverPublicKey && <p>Loading security data...</p>}

        <div className={styles.form}>
          <div className={styles.inputGroup}>
            <label>Email</label>
            <input
              type="email"
              className={styles.input}
              value={email}
              onChange={(e) => setEmail(e.target.value)}
              placeholder="Enter email"
            />
          </div>

          <div className={styles.inputGroup}>
            <label>Password</label>
            <input
              type="password"
              className={styles.input}
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              placeholder="Enter password"
            />
          </div>

          <button
            onClick={handleSubmit}
            className={styles.button}
            disabled={isLoading}
          >
            {isLoading ? "Loading..." : "Sign In"}
          </button>
          {result && <div className={styles.result}>Result: {result}</div>}
        </div>
      </div>
    </div>
  );
};
