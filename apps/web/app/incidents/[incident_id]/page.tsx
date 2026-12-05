import Link from "next/link";
import { cookies } from "next/headers";
import { requireAuthenticatedUser } from "../../../lib/auth";
import IncidentActions from "../IncidentActions";
import IncidentEvidenceLinks from "../IncidentEvidenceLinks";

type Props = { params: Promise<{ incident_id: string }> };

type Incident = {
  incident_id: string;
  title: string;
  description: string;
  status: string;
  created_by: string;
  created_at: string;
  updated_at: string;
  events: Array<{
    source_kind: string;
    event_id: string;
    linked_at: string;
  }>;
  alerts: Array<{
    source_kind: string;
    alert_id: string;
    linked_at: string;
    alert: null | {
      event_id: string;
      robot_id: string;
      rule_id: string;
      severity: string;
      summary: string;
      created_at: string;
    };
  }>;
};

type TimelineEntry = {
  entry_id: string;
  action: string;
  details: string;
  actor_id: string;
  created_at: string;
};

const API_BASE =
  process.env.API_INTERNAL_URL?.replace(/\/$/, "") ?? "http://api:8000";

export const dynamic = "force-dynamic";

function timestamp(value: string) {
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? value : date.toLocaleString();
}

async function apiGet<T>(path: string, token: string): Promise<T> {
  const response = await fetch(`${API_BASE}${path}`, {
    headers: { Authorization: `Bearer ${token}` },
    cache: "no-store",
  });
  if (!response.ok) throw new Error(`API returned HTTP ${response.status}`);
  return response.json() as Promise<T>;
}

export default async function IncidentDetailPage({ params }: Props) {
  await requireAuthenticatedUser();
  const { incident_id } = await params;
  const token = (await cookies()).get("staryan_session")?.value;

  let incident: Incident | null = null;
  let timeline: TimelineEntry[] = [];
  let error = "";

  try {
    if (!token) throw new Error("Authentication required.");
    const encodedId = encodeURIComponent(incident_id);
    [incident, timeline] = await Promise.all([
      apiGet<Incident>(`/v1/incidents/${encodedId}`, token),
      apiGet<TimelineEntry[]>(`/v1/incidents/${encodedId}/timeline`, token),
    ]);
  } catch (err) {
    error =
      err instanceof Error && err.message.includes("404")
        ? "This incident was not found."
        : "Incident details or timeline could not be loaded. Check API availability and retry.";
  }

  return (
    <main className="shell">
      <header className="topbar">
        <Link className="brand-mark" href="/" aria-label="Staryan home">S</Link>
        <div>
          <p className="eyebrow">STARYAN ROBOT BLACKBOX</p>
          <h1>Incident investigation</h1>
        </div>
        <span className="status">TRACE</span>
      </header>

      <section className="trace-page">
        <p className="eyebrow">INVESTIGATION | EVIDENCE TRAIL</p>
        {error || !incident ? (
          <section className="trace-panel">
            <h2 className="trace-heading">Incident unavailable</h2>
            <p className="trace-error" role="alert">{error || "Incident data is unavailable."}</p>
            <p className="trace-meta">Requested incident ID: {incident_id}</p>
          </section>
        ) : (
          <>
            <h2 className="trace-heading">{incident.title}</h2>
            <p className="intro">{incident.description || "No description provided."}</p>

            <section className="trace-panel">
              <div className="section-heading">
                <h3>Incident status</h3>
                <span className={`incident-status ${incident.status}`}>{incident.status}</span>
              </div>
              <dl className="trace-grid">
                <div><dt>Incident ID</dt><dd>{incident.incident_id}</dd></div>
                <div><dt>Created</dt><dd>{timestamp(incident.created_at)}</dd></div>
                <div><dt>Created by user ID</dt><dd>{incident.created_by}</dd></div>
                <div><dt>Last updated</dt><dd>{timestamp(incident.updated_at)}</dd></div>
              </dl>
              <div className="incident-status-controls">
                <h3>Allowed status transitions</h3>
                <IncidentActions incidentId={incident.incident_id} status={incident.status} />
              </div>
            </section>

            <IncidentEvidenceLinks incidentId={incident.incident_id} />
            <section className="trace-panel">
              <div className="section-heading">
                <h3>Associated alerts</h3>
                <span className="count">{incident.alerts.length} linked</span>
              </div>
              {incident.alerts.length === 0 ? (
                <p className="empty">No alerts linked to this incident yet.</p>
              ) : (
                <div className="incident-list">
                  {incident.alerts.map((item) => (
                    <article className="incident-row" key={`${item.source_kind}:${item.alert_id}`}>
                      <div>
                        <span className={`severity ${(item.alert?.severity ?? "info").toLowerCase()}`}>
                          {item.alert?.severity ?? "UNAVAILABLE"}
                        </span>
                        <h3>{item.alert?.summary ?? "Alert details unavailable"}</h3>
                        <p>Source: {item.source_kind} | Rule: {item.alert?.rule_id ?? "Unknown"}</p>
                        <small>Alert ID: {item.alert_id}</small>
                        {item.alert && (
                          <p>
                            Robot: {item.alert.robot_id} | Source event:{" "}
                            <Link className="trace-link" href={`/${item.source_kind === "security_event" ? "security-events" : "telemetry"}/${encodeURIComponent(item.alert.event_id)}`}>
                              {item.alert.event_id}
                            </Link>
                          </p>
                        )}
                      </div>
                    </article>
                  ))}
                </div>
              )}
            </section>

            <section className="trace-panel">
              <div className="section-heading">
                <h3>Associated source events</h3>
                <span className="count">{incident.events.length} linked</span>
              </div>
              {incident.events.length === 0 ? (
                <p className="empty">No source events linked separately. Events referenced by linked alerts appear above.</p>
              ) : (
                <div className="incident-list">
                  {incident.events.map((item) => (
                    <article className="incident-row" key={`${item.source_kind}:${item.event_id}`}>
                      <div>
                        <p>{item.source_kind}</p>
                        <Link className="trace-link" href={`/${item.source_kind === "security_event" ? "security-events" : "telemetry"}/${encodeURIComponent(item.event_id)}`}>
                          Open source event: {item.event_id}
                        </Link>
                      </div>
                      <small>Linked {timestamp(item.linked_at)}</small>
                    </article>
                  ))}
                </div>
              )}
            </section>

            <section className="trace-panel">
              <div className="section-heading">
                <h3>Incident timeline</h3>
                <span className="count">{timeline.length} entries</span>
              </div>
              {timeline.length === 0 ? (
                <p className="empty">No timeline entries were returned.</p>
              ) : (
                <ol className="incident-timeline">
                  {timeline.map((entry) => (
                    <li key={entry.entry_id}>
                      <div>
                        <strong>{entry.action}</strong>
                        <p>{entry.details || "No additional details."}</p>
                        <small>{timestamp(entry.created_at)} | Actor ID {entry.actor_id}</small>
                      </div>
                    </li>
                  ))}
                </ol>
              )}
            </section>
          </>
        )}
        <p className="trace-back">
          <Link className="trace-link" href="/incidents">Back to incident register</Link>
        </p>
      </section>
      <footer>Evidence integrity checks do not independently authenticate event origin. It&apos;s only to observe</footer>
    </main>
  );
}
