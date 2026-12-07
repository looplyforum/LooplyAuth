"use client";

import { Suspense, useState } from "react";
import { useSearchParams } from "next/navigation";
import { LogOut, ShieldAlert } from "lucide-react";

function AccessDeniedContent() {
  const searchParams = useSearchParams();
  const app = searchParams.get("app") || "this application";
  const reason = searchParams.get("reason");
  const [signingOut, setSigningOut] = useState(false);

  async function handleSignOutAndSwitch() {
    setSigningOut(true);
    try {
      await fetch("/api/v1/auth/logout", { method: "POST" });
    } finally {
      window.location.href = `/signin?app=${encodeURIComponent(app)}`;
    }
  }

  return (
    <div className="min-h-screen flex items-center justify-center px-4 py-10 bg-[radial-gradient(ellipse_at_top,_rgba(239,68,68,0.10),_transparent_60%)]">
      <div className="w-full max-w-md rounded-2xl border border-[var(--border)] bg-[var(--card)] p-8 text-center shadow-xl space-y-5">
        <div className="mx-auto flex h-12 w-12 items-center justify-center rounded-2xl bg-red-500/10 text-red-500">
          <ShieldAlert className="h-6 w-6" />
        </div>
        <div className="space-y-2">
          <h1 className="text-2xl font-bold tracking-tight">Access Denied</h1>
          <p className="text-sm text-[var(--muted-foreground)]">
            Your Looply account does not currently have permission to access{" "}
            <strong className="text-[var(--foreground)]">{app}</strong>.
          </p>
          {reason && (
            <p className="text-xs font-mono text-[var(--muted-foreground)]">
              Code: {reason}
            </p>
          )}
        </div>

        <button
          type="button"
          disabled={signingOut}
          onClick={handleSignOutAndSwitch}
          className="inline-flex w-full items-center justify-center gap-2 rounded-xl bg-[var(--primary)] px-4 py-2.5 text-sm font-semibold text-[var(--primary-foreground)] transition hover:opacity-95 disabled:opacity-60"
        >
          <LogOut className="h-4 w-4" />
          <span>
            {signingOut ? "Signing out..." : "Sign out & switch account"}
          </span>
        </button>
      </div>
    </div>
  );
}

export default function AccessDeniedPage() {
  return (
    <Suspense fallback={<div className="min-h-screen" />}>
      <AccessDeniedContent />
    </Suspense>
  );
}
