"use client";

import { FormEvent, useState } from "react";
import Link from "next/link";
import { useRouter } from "next/navigation";

export default function RegisterPage() {
  const router = useRouter();
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [confirmPassword, setConfirmPassword] = useState("");
  const [showPassword, setShowPassword] = useState(false);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);

  async function handleSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setError("");

    if (password.length < 8) {
      setError("Use at least 8 characters for your password.");
      return;
    }

    if (!/[0-9]/.test(password) || !/[^A-Za-z0-9\s]/.test(password)) {
      setError("Include at least one number and one symbol in your password.");
      return;
    }

    if (password !== confirmPassword) {
      setError("The passwords do not match.");
      return;
    }

    setBusy(true);

    try {
      const response = await fetch("/api/auth/register", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ email, password }),
      });

      const result = await response.json().catch(() => ({}));

      if (!response.ok) {
        setError(
          typeof result.detail === "string"
            ? result.detail
            : "Account creation failed. Check your details and try again.",
        );
        return;
      }

      router.replace("/login?registered=1");
    } catch {
      setError("The registration service could not be reached. Please try again.");
    } finally {
      setBusy(false);
    }
  }

  return (
    <main className="auth-page">
      <div className="auth-topbar">
        <Link className="auth-brand" href="/register" aria-label="Staryan registration">
          <span className="auth-brand-mark" aria-hidden="true">
            <svg viewBox="0 0 32 32" fill="none">
              <path d="M16 3.5 27 9.8v12.4L16 28.5 5 22.2V9.8L16 3.5Z" stroke="currentColor" strokeWidth="1.7" />
              <path d="M11 11.5h10M11 16h7M11 20.5h10" stroke="currentColor" strokeWidth="2" strokeLinecap="round" />
            </svg>
          </span>
          <span className="auth-brand-copy">
            <strong>STARYAN</strong>
            <span>ROBOT BLACKBOX</span>
          </span>
        </Link>
        <div className="auth-top-note">
          <span className="auth-top-dot" />
          SECURITY OPERATIONS PLATFORM
        </div>
      </div>

      <div className="auth-layout">
        <section className="auth-form-side" aria-labelledby="register-heading">
          <div className="auth-form-content">
            <div className="auth-mobile-kicker">
              <span className="auth-mini-shield" aria-hidden="true">S</span>
              ROBOT SECURITY MANAGEMENT
            </div>

            <div className="auth-overline">
              <span className="auth-overline-line" />
              CREATE YOUR WORKSPACE ACCOUNT
            </div>

            <h1 id="register-heading" className="auth-heading">
              Start with<br />
              <span>visibility.</span>
            </h1>

            <p className="auth-description">
              Create an account to review robot fleet signals, investigate
              security events, and work with evidence-backed findings.
            </p>

            <form onSubmit={handleSubmit} className="auth-form">
              <div className="auth-field">
                <label htmlFor="email">Work email</label>
                <div className="auth-input-wrap">
                  <svg viewBox="0 0 20 20" fill="none" aria-hidden="true">
                    <rect x="2.5" y="4" width="15" height="12" rx="2.5" stroke="currentColor" strokeWidth="1.4" />
                    <path d="m4 6 6 4.5L16 6" stroke="currentColor" strokeWidth="1.4" strokeLinecap="round" strokeLinejoin="round" />
                  </svg>
                  <input
                    id="email"
                    name="email"
                    type="email"
                    autoComplete="email"
                    autoCapitalize="none"
                    spellCheck={false}
                    placeholder="you@company.com"
                    required
                    minLength={3}
                    maxLength={254}
                    value={email}
                    onChange={(event) => setEmail(event.target.value)}
                  />
                </div>
              </div>

              <div className="auth-field">
                <div className="auth-label-row">
                  <label htmlFor="password">Password</label>
                  <span className="auth-label-hint">8+ characters</span>
                </div>
                <div className="auth-input-wrap">
                  <svg viewBox="0 0 20 20" fill="none" aria-hidden="true">
                    <rect x="3.5" y="8.5" width="13" height="9" rx="2" stroke="currentColor" strokeWidth="1.4" />
                    <path d="M6.5 8.5V6a3.5 3.5 0 0 1 7 0v2.5" stroke="currentColor" strokeWidth="1.4" strokeLinecap="round" />
                    <circle cx="10" cy="12.5" r="1" fill="currentColor" />
                  </svg>
                  <input
                    id="password"
                    name="password"
                    type={showPassword ? "text" : "password"}
                    autoComplete="new-password"
                    placeholder="Create a strong password"
                    required
                    minLength={8}
                    maxLength={256}
                    value={password}
                    onChange={(event) => setPassword(event.target.value)}
                  />
                  <button
                    className="auth-password-toggle"
                    type="button"
                    onClick={() => setShowPassword((visible) => !visible)}
                    aria-label={showPassword ? "Hide password" : "Show password"}
                  >
                    {showPassword ? "Hide" : "Show"}
                  </button>
                </div>
                <span className="auth-label-hint">
                  Include at least one number and one symbol.
                </span>
              </div>

              <div className="auth-field">
                <label htmlFor="confirm-password">Confirm password</label>
                <div className="auth-input-wrap">
                  <svg viewBox="0 0 20 20" fill="none" aria-hidden="true">
                    <rect x="3.5" y="8.5" width="13" height="9" rx="2" stroke="currentColor" strokeWidth="1.4" />
                    <path d="M6.5 8.5V6a3.5 3.5 0 0 1 7 0v2.5" stroke="currentColor" strokeWidth="1.4" strokeLinecap="round" />
                    <path d="m7.7 12.7 1.5 1.5 3.1-3.2" stroke="currentColor" strokeWidth="1.3" strokeLinecap="round" strokeLinejoin="round" />
                  </svg>
                  <input
                    id="confirm-password"
                    name="confirm-password"
                    type={showPassword ? "text" : "password"}
                    autoComplete="new-password"
                    placeholder="Re-enter your password"
                    required
                    maxLength={256}
                    value={confirmPassword}
                    onChange={(event) => setConfirmPassword(event.target.value)}
                  />
                </div>
              </div>

              {error && (
                <div className="auth-error" role="alert">
                  <svg viewBox="0 0 20 20" fill="none" aria-hidden="true">
                    <circle cx="10" cy="10" r="7.5" stroke="currentColor" strokeWidth="1.5" />
                    <path d="M10 6v4.5M10 13.5v.1" stroke="currentColor" strokeWidth="1.7" strokeLinecap="round" />
                  </svg>
                  <span>{error}</span>
                </div>
              )}

              <button className="auth-submit" type="submit" disabled={busy}>
                <span>{busy ? "Creating account..." : "Create account"}</span>
                {!busy && (
                  <svg viewBox="0 0 20 20" fill="none" aria-hidden="true">
                    <path d="M4 10h11M10 5l5 5-5 5" stroke="currentColor" strokeWidth="1.6" strokeLinecap="round" strokeLinejoin="round" />
                  </svg>
                )}
                {busy && <span className="auth-spinner" aria-hidden="true" />}
              </button>
            </form>

            <div className="auth-assurance">
              <svg viewBox="0 0 20 20" fill="none" aria-hidden="true">
                <path d="M10 2.5 16 5v4.7c0 3.5-2.5 6.2-6 7.8-3.5-1.6-6-4.3-6-7.8V5l6-2.5Z" stroke="currentColor" strokeWidth="1.4" strokeLinejoin="round" />
                <path d="m7.5 9.8 1.7 1.7 3.5-3.7" stroke="currentColor" strokeWidth="1.4" strokeLinecap="round" strokeLinejoin="round" />
              </svg>
              <span>New accounts start with viewer access.</span>
            </div>

            <p className="auth-description" style={{ marginTop: 18, marginBottom: 0 }}>
              Already have an account?{" "}
              <Link href="/login" style={{ color: "#0a827a", fontWeight: 750 }}>
                Sign in
              </Link>
            </p>
          </div>

          <footer className="auth-footer">
            <span>STARYAN ROBOT BLACKBOX</span>
            <span>SEE / RECORD / DETECT / TRACE / PROVE</span>
          </footer>
        </section>

        <aside className="auth-preview-side" aria-label="Platform overview">
          <div className="auth-preview-glow" />
          <div className="auth-preview-header">
            <div>
              <div className="auth-preview-eyebrow">THE SECURITY PICTURE</div>
              <h2>See the signal.<br />Keep the evidence.</h2>
            </div>
            <div className="auth-preview-emblem" aria-hidden="true">
              <svg viewBox="0 0 44 44" fill="none">
                <path d="M22 3 38 12v20L22 41 6 32V12L22 3Z" stroke="currentColor" strokeWidth="1.2" />
                <path d="M14 15h16M14 22h11M14 29h16" stroke="currentColor" strokeWidth="1.7" strokeLinecap="round" />
                <circle cx="31" cy="22" r="2.2" fill="#69E0D0" />
              </svg>
            </div>
          </div>

          <div className="auth-preview-card">
            <div className="auth-preview-card-top">
              <div>
                <span className="auth-preview-label">SECURITY WORKFLOW</span>
                <div className="auth-preview-card-title">From signal to evidence</div>
              </div>
              <span className="auth-preview-chip">OVERVIEW</span>
            </div>

            <div className="auth-timeline">
              <div className="auth-timeline-line" />
              <div className="auth-timeline-item">
                <span className="auth-timeline-marker marker-teal" />
                <div className="auth-timeline-copy">
                  <strong>Collect and record</strong>
                  <span>Preserve observed events</span>
                </div>
                <span className="auth-timeline-tag">RECORD</span>
              </div>
              <div className="auth-timeline-item">
                <span className="auth-timeline-marker marker-amber" />
                <div className="auth-timeline-copy">
                  <strong>Review detections</strong>
                  <span>Investigate rule-based alerts</span>
                </div>
                <span className="auth-timeline-tag">DETECT</span>
              </div>
              <div className="auth-timeline-item">
                <span className="auth-timeline-marker marker-blue" />
                <div className="auth-timeline-copy">
                  <strong>Verify evidence</strong>
                  <span>Check package integrity</span>
                </div>
                <span className="auth-timeline-tag">PROVE</span>
              </div>
            </div>
          </div>

          <div className="auth-preview-bottom">
            <div className="auth-preview-status-icon" aria-hidden="true">
              <svg viewBox="0 0 20 20" fill="none">
                <path d="M10 2.5 16 5v4.7c0 3.5-2.5 6.2-6 7.8-3.5-1.6-6-4.3-6-7.8V5l6-2.5Z" stroke="currentColor" strokeWidth="1.3" strokeLinejoin="round" />
                <path d="m7.5 9.8 1.7 1.7 3.5-3.7" stroke="currentColor" strokeWidth="1.3" strokeLinecap="round" strokeLinejoin="round" />
              </svg>
            </div>
            <div>
              <strong>Observability, not intervention</strong>
              <span>Security insight without automatic robot control.</span>
            </div>
          </div>
          <div className="auth-preview-caption">
            STARYAN ROBOT BLACKBOX · SECURITY OBSERVABILITY
          </div>
        </aside>
      </div>
    </main>
  );
}