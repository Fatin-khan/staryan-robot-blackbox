"use client";

import { useState } from "react";

type VerificationResult = {
  valid?: boolean;
  event_id?: string;
  source_environment?: string;
  evidence_status?: string;
  integrity?: string;
  authenticity?: string;
  message?: string;
  detail?: string;
};

export default function EvidenceVerifier() {
  const [file, setFile] = useState<File | null>(null);
  const [result, setResult] = useState<VerificationResult | null>(null);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);

  async function verify() {
    if (!file) {
      setError("Choose an evidence ZIP file first.");
      return;
    }

    setBusy(true);
    setError("");
    setResult(null);

    try {
      const response = await fetch("/api/evidence/verify", {
        method: "POST",
        headers: { "Content-Type": "application/zip" },
        body: file,
      });

      const data = (await response.json()) as VerificationResult;
      if (!response.ok) {
        setError(data.detail ?? `Verification failed (HTTP ${response.status}).`);
        return;
      }

      setResult(data);
    } catch {
      setError("Could not contact the verification service. Check that the web and API services are running.");
    } finally {
      setBusy(false);
    }
  }

  return (
    <section className="data-section" aria-labelledby="evidence-verify-heading">
      <div className="section-heading">
        <div>
          <p className="eyebrow">PROVE</p>
          <h2 id="evidence-verify-heading">Verify an evidence package</h2>
        </div>
      </div>

      <p className="intro">
        Select an exported evidence ZIP to check its structure, manifest,
        provenance fields, and SHA-256 digest. Maximum file size: 10 MiB.
      </p>

      <div className="evidence-verifier">
        <label htmlFor="evidence-zip">Evidence ZIP file</label>
        <input
          id="evidence-zip"
          type="file"
          accept=".zip,application/zip"
          onChange={(event) => {
            setFile(event.target.files?.[0] ?? null);
            setResult(null);
            setError("");
          }}
        />
        <button type="button" onClick={verify} disabled={!file || busy}>
          {busy ? "Verifying…" : "Verify package"}
        </button>
      </div>

      {error && (
        <p className="notice" role="alert">
          Verification failed: {error}
        </p>
      )}

      {result && (
        <article className="verification-result" aria-live="polite">
          <h3>{result.valid ? "Package verification passed" : "Verification result"}</h3>
          <p><strong>Event ID:</strong> {result.event_id ?? "Unavailable"}</p>
          <p><strong>Integrity:</strong> {result.integrity ?? "FAIL"}</p>
          <p><strong>Authenticity:</strong> {result.authenticity ?? "NOT_VERIFIED"}</p>
          <p><strong>Source environment:</strong> {result.source_environment ?? "UNKNOWN"}</p>
          <p><strong>Evidence status:</strong> {result.evidence_status ?? "UNVERIFIED"}</p>
          <p>{result.message ?? "The package verifier returned no explanation."}</p>
          <p className="notice">
            Integrity validation checks internal consistency only. It does not
            establish who created the package or prove that the event originated
            from a genuine physical robot.
          </p>
        </article>
      )}
    </section>
  );
}