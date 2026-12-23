"use client";

import { useRouter } from "next/navigation";
import { useEffect, useState, type FormEvent } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { ApiError, login, me } from "../../lib/api";
import { Loading } from "../../components/ui";

export default function LoginPage() {
  const router = useRouter();
  const queryClient = useQueryClient();
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [error, setError] = useState<string | null>(null);

  const session = useQuery({ queryKey: ["me"], queryFn: me, retry: false });

  useEffect(() => {
    if (session.data) router.replace("/");
  }, [session.data, router]);

  const signIn = useMutation({
    mutationFn: () => login(username, password),
    onSuccess: (result) => {
      queryClient.setQueryData(["me"], result.user);
      router.replace("/");
    },
    onError: (err: unknown) => {
      if (err instanceof ApiError && err.status === 429) {
        setError("Too many login attempts. Try again later.");
      } else if (err instanceof ApiError && err.status !== 401) {
        setError(err.message || "Unable to sign in.");
      } else {
        setError("Invalid username or password.");
      }
    },
  });

  function onSubmit(event: FormEvent) {
    event.preventDefault();
    setError(null);
    signIn.mutate();
  }

  if (session.isLoading) {
    return (
      <div className="center-screen">
        <Loading label="Checking session..." />
      </div>
    );
  }

  return (
    <div className="login-screen">
      <div className="login-card">
        <div className="login-brand">
          <span className="brand-mark" aria-hidden="true" />
          <h1>
            SentinelX<span className="brand-light">Light</span>
          </h1>
        </div>
        <p className="muted">Sign in to the security operations dashboard.</p>
        <form onSubmit={onSubmit} aria-busy={signIn.isPending}>
          <label htmlFor="username">Username</label>
          <input
            id="username"
            name="username"
            autoComplete="username"
            autoFocus
            value={username}
            onChange={(event) => setUsername(event.target.value)}
            required
          />
          <label htmlFor="password">Password</label>
          <input
            id="password"
            name="password"
            type="password"
            autoComplete="current-password"
            value={password}
            onChange={(event) => setPassword(event.target.value)}
            required
          />
          <button type="submit" className="btn btn-primary" disabled={signIn.isPending}>
            {signIn.isPending ? "Signing in..." : "Sign in"}
          </button>
          {error && (
            <p className="error" role="alert">
              {error}
            </p>
          )}
        </form>
        <p className="login-foot muted">Offline SIEM lab - no third-party calls at runtime</p>
      </div>
    </div>
  );
}
