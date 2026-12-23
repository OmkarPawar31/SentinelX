"use client";

import Link from "next/link";
import { usePathname, useRouter } from "next/navigation";
import { useEffect, type ReactNode } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { logout, me } from "../lib/api";
import { Loading } from "./ui";

const NAV = [
  { href: "/", label: "Overview" },
  { href: "/alerts", label: "Alerts" },
  { href: "/incidents", label: "Incidents" },
  { href: "/rules", label: "Rules" },
  { href: "/evaluation", label: "Evaluation" },
];

export function AppShell({ children }: { children: ReactNode }) {
  const router = useRouter();
  const pathname = usePathname();
  const queryClient = useQueryClient();
  const session = useQuery({
    queryKey: ["me"],
    queryFn: me,
    retry: false,
    refetchInterval: 5_000,
  });

  useEffect(() => {
    const onUnauthorized = () => {
      queryClient.clear();
      router.replace("/login");
    };
    window.addEventListener("sentinelx:unauthorized", onUnauthorized);
    return () => window.removeEventListener("sentinelx:unauthorized", onUnauthorized);
  }, [queryClient, router]);

  useEffect(() => {
    if (session.isError) router.replace("/login");
  }, [session.isError, router]);

  const signOut = useMutation({
    mutationFn: logout,
    onSuccess: () => {
      queryClient.clear();
      router.replace("/login");
    },
  });

  if (session.isLoading) {
    return (
      <div className="center-screen">
        <Loading label="Checking session..." />
      </div>
    );
  }

  if (session.isError || !session.data) {
    return (
      <div className="center-screen">
        <Loading label="Redirecting to sign in..." />
      </div>
    );
  }

  return (
    <div className="shell">
      <header className="topbar">
        <Link href="/" className="brand">
          <span className="brand-mark" aria-hidden="true" />
          SentinelX<span className="brand-light">Light</span>
        </Link>
        <nav className="nav" aria-label="Primary">
          {NAV.map((item) => {
            const active = item.href === "/" ? pathname === "/" : pathname.startsWith(item.href);
            return (
              <Link
                key={item.href}
                href={item.href}
                className={active ? "nav-link nav-link-active" : "nav-link"}
                aria-current={active ? "page" : undefined}
              >
                {item.label}
              </Link>
            );
          })}
        </nav>
        <div className="identity">
          <span className="identity-user">{session.data.username}</span>
          <span className="role-pill">{session.data.role}</span>
          <button
            type="button"
            className="btn btn-ghost"
            onClick={() => signOut.mutate()}
            disabled={signOut.isPending}
          >
            {signOut.isPending ? "Signing out..." : "Sign out"}
          </button>
        </div>
      </header>
      <main className="content">{children}</main>
    </div>
  );
}
