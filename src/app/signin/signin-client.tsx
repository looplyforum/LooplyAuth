"use client";

import { useState, type FormEvent } from "react";
import Link from "next/link";
import {
  AlertCircle,
  ArrowRight,
  CheckCircle2,
  Eye,
  EyeOff,
  KeyRound,
  Lock,
  Mail,
  ShieldCheck,
} from "lucide-react";

interface SignInClientProps {
  appSlug: string;
  appName: string;
  redirectUri?: string;
  enroll: boolean;
  initialEmail?: string;
}

interface ChallengeState {
  challengeName: string;
  challengeSession: string;
  challengeParameters: Record<string, string>;
}

const CHALLENGE_LABELS: Record<
  string,
  { title: string; description: string; inputLabel: string; placeholder: string }
> = {
  NEW_PASSWORD_REQUIRED: {
    title: "Set a new password",
    description:
      "Your temporary password must be updated before continuing to Looply.",
    inputLabel: "New password",
    placeholder: "Enter a strong password (min 8 chars)",
  },
  SOFTWARE_TOKEN_MFA: {
    title: "Authenticator verification",
    description: "Enter the 6-digit code from your authenticator app.",
    inputLabel: "Verification code",
    placeholder: "123456",
  },
  SMS_MFA: {
    title: "SMS verification",
    description: "Enter the verification code sent to your registered phone.",
    inputLabel: "SMS code",
    placeholder: "123456",
  },
  EMAIL_OTP: {
    title: "Email verification code",
    description: "Enter the one-time code sent to your email address.",
    inputLabel: "Email code",
    placeholder: "123456",
  },
};

export function SignInClient({
  appSlug,
  appName,
  redirectUri,
  enroll,
  initialEmail = "",
}: SignInClientProps) {
  const [email, setEmail] = useState(initialEmail);
  const [password, setPassword] = useState("");
  const [showPassword, setShowPassword] = useState(false);
  const [challenge, setChallenge] = useState<ChallengeState | null>(null);
  const [challengeAnswer, setChallengeAnswer] = useState("");
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function handleLoginSubmit(e: FormEvent) {
    e.preventDefault();
    setLoading(true);
    setError(null);

    try {
      const res = await fetch("/api/v1/auth/login", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          email,
          password,
          appSlug,
          ...(redirectUri ? { redirectUri } : {}),
          ...(enroll ? { enroll: true } : {}),
        }),
      });

      const data = await res.json();
      if (!res.ok) {
        if (res.status === 403 && data.code === "APP_ACCESS_DENIED") {
          window.location.href = `/access-denied?app=${encodeURIComponent(appSlug)}`;
          return;
        }
        setError(data.message || "Unable to sign in. Please check your credentials.");
        return;
      }

      if (data.challengeRequired) {
        setChallenge({
          challengeName: data.challengeName,
          challengeSession: data.challengeSession,
          challengeParameters: data.challengeParameters ?? {},
        });
        setChallengeAnswer("");
        return;
      }

      window.location.href = data.redirectTo || "/";
    } catch {
      setError("Network error while contacting authentication server.");
    } finally {
      setLoading(false);
    }
  }

  async function handleChallengeSubmit(e: FormEvent) {
    e.preventDefault();
    if (!challenge) return;
    setLoading(true);
    setError(null);

    try {
      const res = await fetch("/api/v1/auth/challenge", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          email,
          challengeName: challenge.challengeName,
          challengeSession: challenge.challengeSession,
          answer: challengeAnswer,
          ...(challenge.challengeName === "NEW_PASSWORD_REQUIRED"
            ? { newPassword: challengeAnswer }
            : {}),
          appSlug,
          ...(redirectUri ? { redirectUri } : {}),
          ...(enroll ? { enroll: true } : {}),
        }),
      });

      const data = await res.json();
      if (!res.ok) {
        if (res.status === 403 && data.code === "APP_ACCESS_DENIED") {
          window.location.href = `/access-denied?app=${encodeURIComponent(appSlug)}`;
          return;
        }
        setError(data.message || "Verification failed. Please try again.");
        return;
      }

      if (data.challengeRequired) {
        setChallenge({
          challengeName: data.challengeName,
          challengeSession: data.challengeSession,
          challengeParameters: data.challengeParameters ?? {},
        });
        setChallengeAnswer("");
        return;
      }

      window.location.href = data.redirectTo || "/";
    } catch {
      setError("Network error while verifying challenge.");
    } finally {
      setLoading(false);
    }
  }

  const challengeMeta = challenge
    ? CHALLENGE_LABELS[challenge.challengeName] ?? {
        title: "Additional verification required",
        description: "Enter the verification code sent to your email or device.",
        inputLabel: "Verification code",
        placeholder: "Enter code",
      }
    : null;

  return (
    <div className="min-h-screen flex items-center justify-center px-4 py-10 bg-[radial-gradient(ellipse_at_top,_rgba(37,99,235,0.12),_transparent_60%)]">
      <div className="w-full max-w-md space-y-6">
        <div className="text-center space-y-2">
          <div className="inline-flex items-center gap-2 rounded-full border border-[var(--border)] bg-[var(--card)] px-3.5 py-1.5 text-xs font-medium shadow-sm">
            <ShieldCheck className="h-4 w-4 text-[var(--primary)]" />
            <span>Looply Single Sign-On</span>
            <span className="rounded-full bg-blue-500/10 px-2 py-0.5 text-[var(--primary)] font-semibold">
              {appName}
            </span>
          </div>
          <h1 className="text-2xl sm:text-3xl font-bold tracking-tight">
            {challenge ? challengeMeta?.title : "Sign in to Looply"}
          </h1>
          <p className="text-sm text-[var(--muted-foreground)]">
            {challenge
              ? challengeMeta?.description
              : `Use your Looply account to continue to ${appName}.`}
          </p>
        </div>

        <div className="rounded-2xl border border-[var(--border)] bg-[var(--card)] p-6 sm:p-8 shadow-xl">
          {enroll && !challenge && (
            <div className="mb-5 flex items-start gap-2.5 rounded-xl border border-blue-500/20 bg-blue-500/10 p-3 text-xs text-[var(--foreground)]">
              <CheckCircle2 className="h-4 w-4 shrink-0 text-[var(--primary)] mt-0.5" />
              <span>
                You already have a Looply account. Sign in with your existing
                password to enable access to <strong>{appName}</strong>.
              </span>
            </div>
          )}

          {error && (
            <div
              role="alert"
              className="mb-5 flex items-start gap-2.5 rounded-xl border border-red-500/25 bg-red-500/10 p-3 text-sm text-red-600 dark:text-red-400"
            >
              <AlertCircle className="h-4 w-4 shrink-0 mt-0.5" />
              <span>{error}</span>
            </div>
          )}

          {!challenge ? (
            <form onSubmit={handleLoginSubmit} className="space-y-4">
              <div className="space-y-1.5">
                <label htmlFor="email" className="block text-sm font-medium">
                  Email address
                </label>
                <div className="relative">
                  <Mail className="pointer-events-none absolute left-3.5 top-1/2 h-4 w-4 -translate-y-1/2 text-[var(--muted-foreground)]" />
                  <input
                    id="email"
                    name="email"
                    type="email"
                    autoComplete="email"
                    required
                    value={email}
                    onChange={(e) => setEmail(e.target.value)}
                    placeholder="you@college.edu"
                    className="w-full rounded-xl border border-[var(--border)] bg-[var(--muted)]/50 py-2.5 pl-10 pr-3.5 text-sm outline-none transition focus:border-[var(--primary)] focus:ring-2 focus:ring-blue-500/20"
                  />
                </div>
              </div>

              <div className="space-y-1.5">
                <div className="flex items-center justify-between">
                  <label htmlFor="password" className="block text-sm font-medium">
                    Password
                  </label>
                  <Link
                    href={`/forgot-password?app=${encodeURIComponent(appSlug)}${
                      redirectUri
                        ? `&redirect_uri=${encodeURIComponent(redirectUri)}`
                        : ""
                    }`}
                    className="text-xs font-medium text-[var(--primary)] hover:underline"
                  >
                    Forgot password?
                  </Link>
                </div>
                <div className="relative">
                  <Lock className="pointer-events-none absolute left-3.5 top-1/2 h-4 w-4 -translate-y-1/2 text-[var(--muted-foreground)]" />
                  <input
                    id="password"
                    name="password"
                    type={showPassword ? "text" : "password"}
                    autoComplete="current-password"
                    required
                    value={password}
                    onChange={(e) => setPassword(e.target.value)}
                    placeholder="••••••••"
                    className="w-full rounded-xl border border-[var(--border)] bg-[var(--muted)]/50 py-2.5 pl-10 pr-10 text-sm outline-none transition focus:border-[var(--primary)] focus:ring-2 focus:ring-blue-500/20"
                  />
                  <button
                    type="button"
                    aria-label={showPassword ? "Hide password" : "Show password"}
                    onClick={() => setShowPassword((v) => !v)}
                    className="absolute right-3 top-1/2 -translate-y-1/2 text-[var(--muted-foreground)] hover:text-[var(--foreground)]"
                  >
                    {showPassword ? (
                      <EyeOff className="h-4 w-4" />
                    ) : (
                      <Eye className="h-4 w-4" />
                    )}
                  </button>
                </div>
              </div>

              <button
                type="submit"
                disabled={loading}
                className="mt-2 flex w-full items-center justify-center gap-2 rounded-xl bg-[var(--primary)] px-4 py-2.5 text-sm font-semibold text-[var(--primary-foreground)] shadow-sm transition hover:opacity-95 active:translate-y-px disabled:opacity-60"
              >
                <span>{loading ? "Signing in..." : "Sign in"}</span>
                {!loading && <ArrowRight className="h-4 w-4" />}
              </button>
            </form>
          ) : (
            <form onSubmit={handleChallengeSubmit} className="space-y-4">
              <div className="space-y-1.5">
                <label
                  htmlFor="challengeAnswer"
                  className="block text-sm font-medium"
                >
                  {challengeMeta?.inputLabel}
                </label>
                <div className="relative">
                  <KeyRound className="pointer-events-none absolute left-3.5 top-1/2 h-4 w-4 -translate-y-1/2 text-[var(--muted-foreground)]" />
                  <input
                    id="challengeAnswer"
                    name="challengeAnswer"
                    type={
                      challenge.challengeName === "NEW_PASSWORD_REQUIRED"
                        ? "password"
                        : "text"
                    }
                    required
                    autoFocus
                    value={challengeAnswer}
                    onChange={(e) => setChallengeAnswer(e.target.value)}
                    placeholder={challengeMeta?.placeholder}
                    className="w-full rounded-xl border border-[var(--border)] bg-[var(--muted)]/50 py-2.5 pl-10 pr-3.5 text-sm outline-none transition focus:border-[var(--primary)] focus:ring-2 focus:ring-blue-500/20"
                  />
                </div>
              </div>

              <button
                type="submit"
                disabled={loading}
                className="flex w-full items-center justify-center gap-2 rounded-xl bg-[var(--primary)] px-4 py-2.5 text-sm font-semibold text-[var(--primary-foreground)] shadow-sm transition hover:opacity-95 active:translate-y-px disabled:opacity-60"
              >
                <span>{loading ? "Verifying..." : "Verify & Continue"}</span>
                {!loading && <ArrowRight className="h-4 w-4" />}
              </button>

              <button
                type="button"
                onClick={() => {
                  setChallenge(null);
                  setError(null);
                }}
                className="w-full text-center text-xs text-[var(--muted-foreground)] hover:text-[var(--foreground)]"
              >
                Use a different account
              </button>
            </form>
          )}
        </div>

        <p className="text-center text-xs text-[var(--muted-foreground)]">
          Protected by Looply Central Identity · One account across Forum,
          Marketplace &amp; Admin
        </p>
      </div>
    </div>
  );
}
