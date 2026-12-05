import Link from "next/link";
import { requireAuthenticatedUser } from "../lib/auth";
import { cookies } from "next/headers";
type SecurityEvent = {
  event_id: string;
  event_type: string;
  observed_at: string;
  source_type: string;
  source_name: string;
  source_environment?: string;
  evidence_status: string;
  severity?: string;
  attributes: Record<string, unknown>;
};

type Alert = {
  alert_id: string;
  event_id: string;
  robot_id: string;
  rule_id: string;
  severity: string;
  summary: string;
  created_at: string;
  source_kind?: "telemetry" | "security_event";
};

const API_BASE =
  process.env.API_INTERNAL_URL?.replace(/\/$/, "") ?? "http://api:8000";

async function getJson<T>(path: string): Promise<T> {
  const cookieStore = await cookies();
  const token = cookieStore.get("staryan_session")?.value;

  if (!token) {
    throw new Error("Missing authenticated session.");
  }

  const response = await fetch(`${API_BASE}${path}`, {
    headers: { Authorization: `Bearer ${token}` },
    cache: "no-store",
  });
  if (!response.ok) {
    throw new Error(`API returned HTTP ${response.status} for ${path}`);
  }
  return response.json() as Promise<T>;
}

function timestamp(value: string): string {
  const parsed = new Date(value);
  return Number.isNaN(parsed.getTime()) ? value : parsed.toLocaleString();
}

function severityClass(severity?: string): string {
  return (severity ?? "INFO").toLowerCase();
}

export const dynamic = "force-dynamic";

export default async function HomePage() {
  await requireAuthenticatedUser();
  const [eventsResult, alertsResult] = await Promise.allSettled([
    getJson<SecurityEvent[]>("/v1/security-events?limit=20"),
    getJson<Alert[]>("/v1/alerts?limit=20"),
  ]);

  const events = eventsResult.status === "fulfilled" ? eventsResult.value : [];
  const alerts = alertsResult.status === "fulfilled" ? alertsResult.value : [];
  const apiOnline =
    eventsResult.status === "fulfilled" && alertsResult.status === "fulfilled";

  return (
    <main className="shell">
      <header className="topbar">
        <div className="brand-mark">S</div>
        <div>
          <p className="eyebrow">STARYAN ROBOT BLACKBOX</p>
          <h1>Staryan Robot Blackbox Platform</h1>
        </div>
        <span className={`status ${apiOnline ? "online" : "offline"}`}>
          {apiOnline ? "API CONNECTED" : "API DEGRADED"}
        </span>
      </header>

      <section className="hero">
        <p className="eyebrow">SEE · RECORD · DETECT · TRACE · PROVE</p>
        <h2>A security platform for robots</h2>
        <p className="intro">
          Staryan Robot Blackbox helps teams monitor robot security events,
          investigate alerts, and trace incidents using structured evidence.
        </p>
        <section className="trace-panel incident-dashboard-link">
          <div>
            <p className="eyebrow">TRACE</p>
            <h3>Incident investigation</h3>
            <p className="intro">
              Group alerts and source events, track investigation status, and
              review the incident timeline.
            </p>
          </div>
          <Link className="incident-button" href="/incidents">
            Open incident register →
          </Link>
        </section>

        {!apiOnline && (
          <p className="notice">
            The dashboard could not load every API resource. Check the API
            container and its logs; displayed empty sections do not mean there
            are no events.
          </p>
        )}

        <div className="grid metrics">
          <article>
            <span className="label">SECURITY EVENTS</span>
            <h3>{eventsResult.status === "fulfilled" ? events.length : "—"}</h3>
            <p>Most recent 20 persisted contract events</p>
          </article>
          <article>
            <span className="label">ALERTS</span>
            <h3>{alertsResult.status === "fulfilled" ? alerts.length : "—"}</h3>
            <p>Most recent alerts from the current detector</p>
          </article>
          <article>
            <span className="label">PROVENANCE</span>
            <h3>Visible</h3>
            <p>Source environment and evidence status are shown per event</p>
          </article>
        </div>

        <section className="data-section">
          <div className="section-heading">
            <div>
              <p className="eyebrow">RECORD</p>
              <h2>Recent security events</h2>
            </div>
            <span className="count">{events.length} loaded</span>
          </div>

          {events.length === 0 ? (
            <p className="empty">
              {eventsResult.status === "rejected"
                ? "Security events could not be loaded from the API."
                : "No contract-validated security events have been recorded yet. Run a simulator scenario to populate this view."}
            </p>
          ) : (
            <div className="table-wrap">
              <table>
                <thead>
                  <tr>
                    <th>Event</th>
                    <th>Severity</th>
                    <th>Observed</th>
                    <th>Environment</th>
                    <th>Evidence</th>
                  </tr>
                </thead>
                <tbody>
                  {events.map((event) => (
                    <tr key={event.event_id}>
                      <td>
                        <strong>{event.event_type}</strong>
                        <small>{event.source_name}</small>
                        <small>{event.event_id}</small>
                        <a className="trace-link" href={`/security-events/${encodeURIComponent(event.event_id)}`}>
                          Trace security event →
                        </a>
                      </td>
                      <td>
                        <span className={`severity ${severityClass(event.severity)}`}>
                          {event.severity ?? "INFO"}
                        </span>
                      </td>
                      <td>{timestamp(event.observed_at)}</td>
                      <td>{event.source_environment ?? "UNKNOWN"}</td>
                      <td>{event.evidence_status}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </section>

        <section className="data-section">
          <div className="section-heading">
            <div>
              <p className="eyebrow">DETECT</p>
              <h2>Recent alerts</h2>
            </div>
            <span className="count">{alerts.length} loaded</span>
          </div>

          {alerts.length === 0 ? (
            <p className="empty">
              {alertsResult.status === "rejected"
                ? "Alerts could not be loaded from the API."
                : "No alerts returned by the existing detector."}
            </p>
          ) : (
            <div className="alert-list">
              {alerts.map((alert) => (
                <article className="alert-row" key={alert.alert_id}>
                  <span className={`severity ${severityClass(alert.severity)}`}>
                    {alert.severity}
                  </span>
                  <div>
                    <h3>{alert.summary}</h3>
                    <p>
                      Rule: {alert.rule_id} · Robot: {alert.robot_id}
                    </p>
                    <small>
                      {timestamp(alert.created_at)} · Event{" "}
                      <a
                        href={`/${alert.source_kind === "security_event" ? "security-events" : "telemetry"}/${encodeURIComponent(alert.event_id)}`}
                      >
                        {alert.event_id}
                      </a>
                    </small>
                    <a
                      className="trace-link"
                      href={`/${alert.source_kind === "security_event" ? "security-events" : "telemetry"}/${encodeURIComponent(alert.event_id)}`}
                    >
                      View source event →
                    </a>
                  </div>
                </article>
              ))}
            </div>
          )}
        </section>
      </section>
    </main>
  );
}
