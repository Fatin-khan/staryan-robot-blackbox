"use client";

import { FormEvent, useEffect, useState } from "react";
import { useRouter } from "next/navigation";

export default function LoginPage() {
  const router = useRouter();
  const [registered, setRegistered] = useState(false);

  useEffect(() => {
    const params = new URLSearchParams(window.location.search);
    setRegistered(params.get("registered") === "1");
  }, []);
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [showPassword, setShowPassword] = useState(false);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);

  async function handleSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setError("");
    setBusy(true);

    try {
      const response = await fetch("/api/auth/login", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ email, password }),
      });

      const result = await response.json().catch(() => ({}));

      if (!response.ok) {
        setError(
          typeof result.detail === "string"
            ? result.detail
            : "Sign-in failed. Check your credentials and try again.",
        );
        return;
      }

      router.replace("/");
      router.refresh();
    } catch {
      setError("The sign-in service could not be reached. Please try again.");
    } finally {
      setBusy(false);
    }
  }

  return (
    <main className="auth-page">
      <div className="auth-topbar">
        <a className="auth-brand" href="/login" aria-label="Staryan sign in">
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
        </a>
        <div className="auth-top-note">
          <span className="auth-top-dot" />
          SECURITY OPERATIONS PLATFORM
        </div>
      </div>

      <div className="auth-layout">
        <section className="auth-form-side" aria-labelledby="auth-heading">
          <div className="auth-form-content">
            <div className="auth-mobile-kicker">
              <span className="auth-mini-shield" aria-hidden="true">S</span>
              ROBOT SECURITY MANAGEMENT
            </div>

            <div className="auth-overline">
              <span className="auth-overline-line" />
              SECURE WORKSPACE ACCESS
            </div>

            <h1 id="auth-heading" className="auth-heading">
              Welcome<br />
              <span>back.</span>
            </h1>

            <p className="auth-description">
              Sign in to investigate security events, monitor your robot fleet,
              and preserve the evidence that matters.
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
                    autoComplete="username"
                    autoCapitalize="none"
                    spellCheck={false}
                    placeholder="you@company.com"
                    required
                    maxLength={254}
                    value={email}
                    onChange={(event) => setEmail(event.target.value)}
                  />
                </div>
              </div>

              <div className="auth-field">
                <div className="auth-label-row">
                  <label htmlFor="password">Password</label>
                  <span className="auth-label-hint">Your account password</span>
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
                    autoComplete="current-password"
                    placeholder="Enter your password"
                    required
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
                    {showPassword ? (
                      <svg viewBox="0 0 20 20" fill="none" aria-hidden="true">
                        <path d="M3 3 17 17M8.6 8.7a2 2 0 0 0 2.7 2.7" stroke="currentColor" strokeWidth="1.4" strokeLinecap="round" />
                        <path d="M7.1 4.2A8.5 8.5 0 0 1 10 3.7c4.5 0 7.3 4.5 7.3 4.5a12 12 0 0 1-2.2 2.6M5.1 5.1C3.5 6.2 2.7 8.2 2.7 8.2s2.8 4.5 7.3 4.5c.7 0 1.3-.1 1.9-.3" stroke="currentColor" strokeWidth="1.4" strokeLinecap="round" />
                      </svg>
                    ) : (
                      <svg viewBox="0 0 20 20" fill="none" aria-hidden="true">
                        <path d="M2.7 10s2.8-4.5 7.3-4.5 7.3 4.5 7.3 4.5-2.8 4.5-7.3 4.5S2.7 10 2.7 10Z" stroke="currentColor" strokeWidth="1.4" />
                        <circle cx="10" cy="10" r="2" stroke="currentColor" strokeWidth="1.4" />
                      </svg>
                    )}
                  </button>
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
                <span>{busy ? "Signing in..." : "Sign in to workspace"}</span>
                {!busy && (
                  <svg viewBox="0 0 20 20" fill="none" aria-hidden="true">
                    <path d="M4 10h11M10 5l5 5-5 5" stroke="currentColor" strokeWidth="1.6" strokeLinecap="round" strokeLinejoin="round" />
                  </svg>
                )}
                {busy && <span className="auth-spinner" aria-hidden="true" />}
              </button>
            </form>

            {registered && (
              <div className="auth-success" role="status">
                Account created successfully. You can now sign in.
              </div>
            )}

            <p className="auth-register-link">
              New to Staryan? <a href="/register">Create an account</a>
            </p>

            <div className="auth-assurance">
              <svg viewBox="0 0 20 20" fill="none" aria-hidden="true">
                <path d="M10 2.5 16 5v4.7c0 3.5-2.5 6.2-6 7.8-3.5-1.6-6-4.3-6-7.8V5l6-2.5Z" stroke="currentColor" strokeWidth="1.4" strokeLinejoin="round" />
                <path d="m7.5 9.8 1.7 1.7 3.5-3.7" stroke="currentColor" strokeWidth="1.4" strokeLinecap="round" strokeLinejoin="round" />
              </svg>
              <span>Protected access to your security workspace.</span>
            </div>
          </div>

          <footer className="auth-footer">
            <span>STARYAN ROBOT BLACKBOX</span>
            <span>SEE / RECORD / DETECT / TRACE / PROVE</span>
          </footer>
        </section>

        <aside className="auth-preview-side" aria-label="Illustrative platform interface preview">
          <div className="auth-preview-glow" />
          <div className="auth-preview-header">
            <div>
              <div className="auth-preview-eyebrow">THE SECURITY PICTURE</div>
              <h2>Every signal.<br />A clearer picture.</h2>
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
                <span className="auth-preview-label">FLEET OBSERVABILITY</span>
                <div className="auth-preview-card-title">Security overview</div>
              </div>
              <span className="auth-preview-chip">SAMPLE VIEW</span>
            </div>

            <div className="auth-preview-metrics">
              <div className="auth-metric">
                <span className="auth-metric-label">EVENT STREAM</span>
                <strong>SEE <span className="auth-metric-arrow">↗</span></strong>
                <span className="auth-metric-foot"><i className="auth-dot-teal" /> Collection pipeline</span>
              </div>
              <div className="auth-metric">
                <span className="auth-metric-label">DETECTION</span>
                <strong>DETECT</strong>
                <span className="auth-metric-foot"><i className="auth-dot-blue" /> Rule-based analysis</span>
              </div>
            </div>

            <div className="auth-preview-divider" />

            <div className="auth-timeline-heading">
              <span>EVENT TRACE</span>
              <span>ILLUSTRATIVE</span>
            </div>

            <div className="auth-timeline">
              <div className="auth-timeline-line" />
              <div className="auth-timeline-item">
                <span className="auth-timeline-marker marker-teal" />
                <div className="auth-timeline-copy">
                  <strong>System telemetry recorded</strong>
                  <span>Normalized security event</span>
                </div>
                <span className="auth-timeline-tag">RECORD</span>
              </div>
              <div className="auth-timeline-item">
                <span className="auth-timeline-marker marker-amber" />
                <div className="auth-timeline-copy">
                  <strong>Detection rule evaluated</strong>
                  <span>Security signal reviewed</span>
                </div>
                <span className="auth-timeline-tag">DETECT</span>
              </div>
              <div className="auth-timeline-item">
                <span className="auth-timeline-marker marker-blue" />
                <div className="auth-timeline-copy">
                  <strong>Evidence chain available</strong>
                  <span>Integrity verification workflow</span>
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
              <strong>Evidence-led security</strong>
              <span>Visibility without automatic robot intervention.</span>
            </div>
          </div>

          <div className="auth-preview-caption">
            CONCEPTUAL UI PREVIEW · NOT LIVE ROBOT DATA
          </div>
        </aside>
      </div>
    </main>
  );
}