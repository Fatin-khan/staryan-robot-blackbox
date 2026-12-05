import Link from "next/link";
import { cookies } from "next/headers";
import { requireAuthenticatedUser } from "../../lib/auth";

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

function timestamp(value: string): string {
  const parsed = new Date(value);
  return Number.isNaN(parsed.getTime()) ? value : parsed.toLocaleString();
}

function severityClass(severity?: string): string {
  return (severity ?? "INFO").toLowerCase();
}

async function getAlerts(): Promise<Alert[]> {
  const cookieStore = await cookies();
  const token = cookieStore.get("staryan_session")?.value;

  if (!token) {
    throw new Error("Missing authenticated session.");
  }

  const response = await fetch(`${API_BASE}/v1/alerts?limit=100`, {
    headers: { Authorization: `Bearer ${token}` },
    cache: "no-store",
  });

  if (!response.ok) {
    throw new Error(`Alerts API returned HTTP ${response.status}.`);
  }

  return response.json() as Promise<Alert[]>;
}

export default async function AlertsPage() {
  await requireAuthenticatedUser();

  let alerts: Alert[] = [];
  let loadError = false;

  try {
    alerts = await getAlerts();
  } catch {
    loadError = true;
  }

  return (
    <main className="shell">
      <header className="topbar">
        <div className="brand-mark">S</div>
        <div>
          <p className="eyebrow">STARYAN ROBOT BLACKBOX</p>
          <h1>Security alerts</h1>
          <p className="muted">
            Deterministic detections from telemetry and contract security events.
          </p>
        </div>
      </header>

      <section className="data-section">
        <div className="section-heading">
          <div>
            <p className="eyebrow">DETECT</p>
            <h2>Alert register</h2>
          </div>
          <span className="count">
            {loadError ? "Unavailable" : `${alerts.length} loaded`}
          </span>
        </div>

        <p>
          <Link className="trace-link" href="/">Dashboard</Link>
          {" | "}
          <Link className="trace-link" href="/incidents">
            Open incident register
          </Link>
        </p>

        {loadError ? (
          <p className="empty">
            Alerts could not be loaded. Check the API connection and try again.
          </p>
        ) : alerts.length === 0 ? (
          <p className="empty">No alerts were returned by the detection engine.</p>
        ) : (
          <div className="alert-list">
            {alerts.map((alert) => {
              const sourceKind =
                alert.source_kind === "security_event"
                  ? "security-events"
                  : "telemetry";
              const sourceLabel =
                alert.source_kind === "security_event"
                  ? "Security event"
                  : "Telemetry event";

              return (
                <article className="alert-row" key={alert.alert_id}>
                  <span className={`severity ${severityClass(alert.severity)}`}>
                    {alert.severity}
                  </span>
                  <div>
                    <h3>{alert.summary}</h3>
                    <p>
                      Rule: {alert.rule_id} | Robot: {alert.robot_id}
                    </p>
                    <p>
                      Source: {sourceLabel}
                    </p>
                    <small>
                      {timestamp(alert.created_at)} | Alert ID: {alert.alert_id}
                    </small>
                    <p>
                      <Link
                        className="trace-link"
                        href={`/${sourceKind}/${encodeURIComponent(alert.event_id)}`}
                      >
                        View source event: {alert.event_id}
                      </Link>
                    </p>
                  </div>
                </article>
              );
            })}
          </div>
        )}
      </section>

      <footer>
        Alert records support investigation and observability; they do not
        automatically control, stop, block, or isolate a robot.
      </footer>
    </main>
  );
}