import { requireAuthenticatedUser } from "../../../lib/auth";
import Link from "next/link";
import { cookies } from "next/headers";

type TelemetryEvent = {
  event_id: string;
  robot_id: string;
  event_type: string;
  observed_at: string;
  source: string;
  payload: unknown;
  created_at: string;
};

const API_BASE =
  process.env.API_INTERNAL_URL?.replace(/\/$/, "") ?? "http://api:8000";

export const dynamic = "force-dynamic";

type Props = {
  params: Promise<{ event_id: string }>;
};

function timestamp(value: string): string {
  const parsed = new Date(value);
  return Number.isNaN(parsed.getTime()) ? value : parsed.toLocaleString();
}

async function getTelemetryEvent(eventId: string): Promise<TelemetryEvent> {
  const cookieStore = await cookies();
  const token = cookieStore.get("staryan_session")?.value;

  if (!token) {
    throw new Error("Missing authenticated session.");
  }

  const response = await fetch(
    `${API_BASE}/v1/telemetry/events/${encodeURIComponent(eventId)}`,
    {
      headers: { Authorization: `Bearer ${token}` },
      cache: "no-store",
    },
  );

  if (!response.ok) {
    throw new Error(`API returned HTTP ${response.status}`);
  }

  return response.json() as Promise<TelemetryEvent>;
}

export default async function TelemetryDetailPage({ params }: Props) {
  await requireAuthenticatedUser();
  const { event_id } = await params;

  let event: TelemetryEvent | null = null;
  let errorMessage: string | null = null;

  try {
    event = await getTelemetryEvent(event_id);
  } catch (error) {
    const message =
      error instanceof Error ? error.message : "An unexpected error occurred.";

    errorMessage = message.includes("HTTP 404")
      ? "The referenced telemetry event was not found."
      : "The source event could not be loaded. Check API availability and try again.";
  }

  return (
    <main className="shell">
      <header className="topbar">
        <div className="brand-mark">S</div>
        <div>
          <p className="eyebrow">STARYAN ROBOT BLACKBOX</p>
          <h1>Staryan Robot Blackbox Platform</h1>
        </div>
        <span className="status">TRACE</span>
      </header>

      <section className="trace-page">
        <p className="eyebrow">TRACE · SOURCE TELEMETRY</p>
        <h2 className="trace-heading">Original event record</h2>
        <p className="intro">
          Read-only inspection of the telemetry event referenced by the alert.
          This record is distinct from the contract security-event stream.
        </p>

        {errorMessage ? (
          <section className="trace-panel">
            <h3>Source event unavailable</h3>
            <p className="trace-error">{errorMessage}</p>
            <p className="trace-meta">
              Requested event ID: {event_id}
            </p>
          </section>
        ) : event ? (
          <>
            <section className="trace-panel">
              <div className="section-heading">
                <h3>Event details</h3>
                <span className="count">Telemetry record</span>
              </div>

              <dl className="trace-grid">
                <div>
                  <dt>Event ID</dt>
                  <dd>{event.event_id}</dd>
                </div>
                <div>
                  <dt>Robot ID</dt>
                  <dd>{event.robot_id}</dd>
                </div>
                <div>
                  <dt>Event type</dt>
                  <dd>{event.event_type}</dd>
                </div>
                <div>
                  <dt>Source</dt>
                  <dd>{event.source}</dd>
                </div>
                <div>
                  <dt>Observed at</dt>
                  <dd>{timestamp(event.observed_at)}</dd>
                </div>
                <div>
                  <dt>Received / created at</dt>
                  <dd>{timestamp(event.created_at)}</dd>
                </div>
              </dl>
            </section>

            <section className="trace-panel">
              <div className="section-heading">
                <h3>Original payload</h3>
                <span className="count">Stored telemetry data</span>
              </div>
              <pre className="trace-payload">
                {JSON.stringify(event.payload, null, 2) ?? "No payload recorded."}
              </pre>
            </section>
          </>
        ) : null}

        <p className="trace-back">
          <Link className="trace-link" href="/">
            ← Back to dashboard
          </Link>
        </p>
      </section>
    </main>
  );
}