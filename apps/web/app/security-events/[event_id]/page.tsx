import { requireAuthenticatedUser } from "../../../lib/auth";
import Link from "next/link";
import { cookies } from "next/headers";

import EvidenceVerifier from "./EvidenceVerifier";

type SecurityEvent = {
  event_id?: string;
  event_type?: string;
  observed_at?: string;
  source_type?: string;
  source_name?: string;
  source_environment?: string;
  evidence_status?: string;
  [key: string]: unknown;
};

type Props = {
  params: Promise<{ event_id: string }>;
};

const API_BASE =
  process.env.API_INTERNAL_URL?.replace(/\/$/, "") ?? "http://api:8000";

export default async function SecurityEventDetailPage({ params }: Props) {
  await requireAuthenticatedUser();
  const { event_id } = await params;
  let event: SecurityEvent | null = null;
  let errorMessage: string | null = null;

  try {
    const cookieStore = await cookies();
    const token = cookieStore.get("staryan_session")?.value;

    if (!token) {
      throw new Error("Missing authenticated session.");
    }

    const response = await fetch(
      `${API_BASE}/v1/security-events/${encodeURIComponent(event_id)}`,
      {
        headers: { Authorization: `Bearer ${token}` },
        cache: "no-store",
      },
    );

    if (!response.ok) {
      throw new Error(response.status === 404 ? "HTTP 404" : "API request failed");
    }

    event = (await response.json()) as SecurityEvent;
  } catch (error) {
    errorMessage =
      error instanceof Error && error.message === "HTTP 404"
        ? "The referenced security event was not found."
        : "The security event could not be loaded. Check API availability and try again.";
  }

  return (
    <main className="trace-page">
      <p className="eyebrow">TRACE · SECURITY EVENT</p>
      <h2 className="trace-heading">Original security event</h2>
      <p className="intro">
        Read-only inspection of the persisted contract security event and its provenance.
      </p>

      {errorMessage ? (
        <section>
          <p className="trace-error">{errorMessage}</p>
          <p className="trace-meta">Requested event ID: {event_id}</p>
        </section>
      ) : event ? (
        <>
          <section>
            <div className="section-heading">
              <h3>Event details</h3>
              <span className="count">Security event</span>
            </div>
            <dl className="trace-grid">
              <div><dt>Event ID</dt><dd>{String(event.event_id ?? event_id)}</dd></div>
              <div><dt>Event type</dt><dd>{String(event.event_type ?? "Unavailable")}</dd></div>
              <div><dt>Observed at</dt><dd>{String(event.observed_at ?? "Unavailable")}</dd></div>
              <div><dt>Source</dt><dd>{String(event.source_name ?? event.source_type ?? "Unavailable")}</dd></div>
              <div><dt>Source environment</dt><dd>{String(event.source_environment ?? "UNKNOWN")}</dd></div>
              <div><dt>Evidence status</dt><dd>{String(event.evidence_status ?? "UNVERIFIED")}</dd></div>
            </dl>
          </section>

          <section>
            <div className="section-heading">
              <h3>Evidence package</h3>
              <span className="count">ZIP export</span>
            </div>
            <p className="intro">
              Download the event and integrity manifest for independent integrity checking.
              A successful integrity check does not authenticate the event origin.
            </p>
            <a
              className="trace-link"
              href={`/security-events/${encodeURIComponent(event_id)}/evidence`}
            >
              Download evidence package →
            </a>
          </section>

          <section>
            <div className="section-heading">
              <h3>Stored event document</h3>
            </div>
            <pre className="trace-payload">{JSON.stringify(event, null, 2)}</pre>
          </section>
        </>
      ) : null}

      <p className="trace-back">
        <Link className="trace-link" href="/">← Back to dashboard</Link>
      </p>

      <EvidenceVerifier />
      </main>
  );
}