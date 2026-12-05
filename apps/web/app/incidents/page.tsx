import Link from "next/link";
import { cookies } from "next/headers";
import { requireAuthenticatedUser } from "../../lib/auth";
import IncidentActions from "./IncidentActions";

type Incident = {
  incident_id: string;
  title: string;
  description: string;
  status: string;
  created_at: string;
  updated_at: string;
};

const API_BASE =
  process.env.API_INTERNAL_URL?.replace(/\/$/, "") ?? "http://api:8000";

export const dynamic = "force-dynamic";

function timestamp(value: string) {
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? value : date.toLocaleString();
}

export default async function IncidentsPage() {
  await requireAuthenticatedUser();
  let incidents: Incident[] = [];
  let error = "";

  try {
    const token = (await cookies()).get("staryan_session")?.value;
    if (!token) throw new Error("Authentication required.");
    const response = await fetch(`${API_BASE}/v1/incidents?limit=100`, {
      headers: { Authorization: `Bearer ${token}` },
      cache: "no-store",
    });
    if (!response.ok) throw new Error(`Incident API returned HTTP ${response.status}`);
    incidents = await response.json();
  } catch {
    error = "Incidents could not be loaded. Check API availability and retry.";
  }

  return (
    <main className="shell">
      <header className="topbar">
        <Link className="brand-mark" href="/" aria-label="Staryan home">S</Link>
        <div>
          <p className="eyebrow">STARYAN ROBOT BLACKBOX</p>
          <h1>Incident investigation</h1>
        </div>
        <span className="status">INVESTIGATE</span>
      </header>

      <section className="trace-page">
        <p className="eyebrow">TRACE · RESPOND · PROVE</p>
        <h2 className="trace-heading">Incident register</h2>
        <p className="intro">
          Group related alerts and source events into an auditable investigation.
          Status changes are recorded in the incident timeline.
        </p>

        <IncidentActions />

        <section className="trace-panel">
          <div className="section-heading">
            <h3>Incidents</h3>
            <span className="count">{incidents.length} loaded</span>
          </div>
          {error ? (
            <p className="trace-error" role="alert">{error}</p>
          ) : incidents.length === 0 ? (
            <p className="empty">No incidents yet. Create one above to begin an investigation.</p>
          ) : (
            <div className="incident-list">
              {incidents.map((incident) => (
                <article className="incident-row" key={incident.incident_id}>
                  <div>
                    <span className={`incident-status ${incident.status}`}>{incident.status}</span>
                    <h3>
                      <Link href={`/incidents/${encodeURIComponent(incident.incident_id)}`}>
                        {incident.title}
                      </Link>
                    </h3>
                    <p>{incident.description || "No description provided."}</p>
                    <small>{timestamp(incident.created_at)} · ID {incident.incident_id}</small>
                  </div>
                  <Link className="trace-link" href={`/incidents/${encodeURIComponent(incident.incident_id)}`}>
                    Open investigation →
                  </Link>
                </article>
              ))}
            </div>
          )}
        </section>
        <p className="trace-back"><Link className="trace-link" href="/">← Back to dashboard</Link></p>
      </section>
    </main>
  );
}