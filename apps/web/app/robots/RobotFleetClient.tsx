"use client";

import { FormEvent, useCallback, useEffect, useState } from "react";

type Robot = {
  robot_id: string;
  name: string;
  organization_id: string | null;
  site_id: string | null;
  is_active: boolean;
  created_at: string;
};

type EdgeNode = {
  edge_node_id: string;
  robot_id: string;
  name: string;
  is_active: boolean;
  enrolled_at: string;
  last_heartbeat_at: string | null;
  last_event_sequence: number | null;
};

type EnrollmentToken = {
  token_id: string;
  robot_id: string;
  token: string;
  expires_at: string;
  single_use: boolean;
};

async function responseError(response: Response): Promise<string> {
  try {
    const body = await response.json();
    return typeof body.detail === "string"
      ? body.detail
      : `Request failed (HTTP ${response.status}).`;
  } catch {
    return `Request failed (HTTP ${response.status}).`;
  }
}

function dateLabel(value: string | null): string {
  if (!value) return "Never recorded";
  const parsed = new Date(value);
  return Number.isNaN(parsed.getTime()) ? value : parsed.toLocaleString();
}

export default function RobotFleetClient({ role }: { role: string }) {
  const [robots, setRobots] = useState<Robot[]>([]);
  const [edgeNodes, setEdgeNodes] = useState<EdgeNode[]>([]);
  const [loading, setLoading] = useState(true);
  const [loadError, setLoadError] = useState("");
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState("");
  const [error, setError] = useState("");
  const [robotName, setRobotName] = useState("");
  const [organizationId, setOrganizationId] = useState("");
  const [siteId, setSiteId] = useState("");
  const [selectedRobot, setSelectedRobot] = useState("");
  const [expiryMinutes, setExpiryMinutes] = useState("30");
  const [issuedToken, setIssuedToken] = useState<EnrollmentToken | null>(null);
  const [copied, setCopied] = useState(false);

  const loadInventory = useCallback(async () => {
    setLoading(true);
    setLoadError("");

    try {
      const [robotResponse, edgeResponse] = await Promise.all([
        fetch("/api/robots", { cache: "no-store" }),
        fetch("/api/edge-nodes", { cache: "no-store" }),
      ]);

      if (!robotResponse.ok) throw new Error(await responseError(robotResponse));
      if (!edgeResponse.ok) throw new Error(await responseError(edgeResponse));

      const [robotData, edgeData] = await Promise.all([
        robotResponse.json() as Promise<Robot[]>,
        edgeResponse.json() as Promise<EdgeNode[]>,
      ]);

      setRobots(robotData);
      setEdgeNodes(edgeData);
      setSelectedRobot((current) => {
        if (current && robotData.some((robot) => robot.robot_id === current)) {
          return current;
        }
        return robotData.find((robot) => robot.is_active)?.robot_id ?? "";
      });
    } catch (cause) {
      setLoadError(
        cause instanceof Error ? cause.message : "Could not load fleet inventory.",
      );
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadInventory();
  }, [loadInventory]);

  async function createRobot(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setBusy(true);
    setError("");
    setMessage("");
    setIssuedToken(null);

    try {
      const response = await fetch("/api/robots", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          name: robotName.trim(),
          organization_id: organizationId.trim() || null,
          site_id: siteId.trim() || null,
        }),
      });

      if (!response.ok) throw new Error(await responseError(response));

      const created = (await response.json()) as Robot;
      setRobotName("");
      setOrganizationId("");
      setSiteId("");
      setSelectedRobot(created.robot_id);
      setMessage(`Robot "${created.name}" created successfully.`);
      await loadInventory();
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : "Robot creation failed.");
    } finally {
      setBusy(false);
    }
  }

  async function issueToken(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!selectedRobot) return;

    setBusy(true);
    setError("");
    setMessage("");
    setIssuedToken(null);
    setCopied(false);

    try {
      const response = await fetch(
        `/api/robots/${encodeURIComponent(selectedRobot)}/enrollment-tokens`,
        {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ expires_in_minutes: Number(expiryMinutes) }),
        },
      );

      if (!response.ok) throw new Error(await responseError(response));

      const issued = (await response.json()) as EnrollmentToken;
      setIssuedToken(issued);
      setMessage("Enrollment token issued. Copy it now; it cannot be retrieved later.");
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : "Token issuance failed.");
    } finally {
      setBusy(false);
    }
  }

  async function copyToken() {
    if (!issuedToken) return;

    try {
      await navigator.clipboard.writeText(issuedToken.token);
      setCopied(true);
    } catch {
      setError("Clipboard access failed. Select and copy the token manually.");
    }
  }

  return (
    <main className="shell">
      <header className="topbar">
        <div className="brand-mark" aria-hidden="true">S</div>
        <div>
          <p className="eyebrow">RECORD · IDENTIFY · ENROLL</p>
          <h1>Robot Fleet</h1>
          <p className="muted">
            Manage robot identities, enrollment credentials, and registered Edge Agents.
          </p>
        </div>
      </header>

      <section className="data-section">
        <div className="section-heading">
          <div>
            <p className="eyebrow">INVENTORY</p>
            <h2>Registered robots</h2>
          </div>
          <span className="count">
            {loading ? "Loading…" : loadError ? "Unavailable" : `${robots.length} robots`}
          </span>
        </div>

        {loadError ? (
          <div className="empty" role="alert">
            <p>Fleet inventory could not be loaded.</p>
            <p>{loadError}</p>
            <button className="fleet-button" type="button" onClick={() => void loadInventory()}>
              Retry inventory
            </button>
          </div>
        ) : loading ? (
          <p className="empty" role="status">Loading persisted fleet records…</p>
        ) : robots.length === 0 ? (
          <p className="empty">No robots have been registered yet. Create one below to begin enrollment.</p>
        ) : (
          <div className="table-wrap">
            <table className="fleet-table">
              <thead>
                <tr>
                  <th>Robot</th>
                  <th>Status</th>
                  <th>Organization / site</th>
                  <th>Created</th>
                  <th>Robot ID</th>
                </tr>
              </thead>
              <tbody>
                {robots.map((robot) => (
                  <tr key={robot.robot_id}>
                    <td>{robot.name}</td>
                    <td>
                      <span className={`fleet-state ${robot.is_active ? "active" : "inactive"}`}>
                        {robot.is_active ? "Active" : "Inactive"}
                      </span>
                    </td>
                    <td>{robot.organization_id || "—"} / {robot.site_id || "—"}</td>
                    <td>{dateLabel(robot.created_at)}</td>
                    <td className="fleet-id">{robot.robot_id}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>

      {role === "admin" && (
      <div className="fleet-two-column">
        <section className="data-section">
          <div className="section-heading">
            <div>
              <p className="eyebrow">IDENTITY</p>
              <h2>Register a robot</h2>
            </div>
          </div>
          <form className="fleet-form" onSubmit={createRobot}>
            <label>
              Robot name <span aria-hidden="true">*</span>
              <input
                required
                maxLength={128}
                value={robotName}
                onChange={(event) => setRobotName(event.target.value)}
                placeholder="e.g. assembly-line-robot-01"
              />
            </label>
            <label>
              Organization ID <span className="muted">(optional)</span>
              <input
                maxLength={36}
                value={organizationId}
                onChange={(event) => setOrganizationId(event.target.value)}
                placeholder="Organization UUID"
              />
            </label>
            <label>
              Site ID <span className="muted">(optional)</span>
              <input
                maxLength={36}
                value={siteId}
                onChange={(event) => setSiteId(event.target.value)}
                placeholder="Site UUID"
              />
            </label>
            <button className="fleet-button" type="submit" disabled={busy}>
              {busy ? "Working…" : "Create robot"}
            </button>
          </form>
        </section>

        <section className="data-section">
          <div className="section-heading">
            <div>
              <p className="eyebrow">ENROLLMENT</p>
              <h2>Issue a one-time token</h2>
            </div>
          </div>
          <form className="fleet-form" onSubmit={issueToken}>
            <label>
              Active robot
              <select
                required
                value={selectedRobot}
                onChange={(event) => setSelectedRobot(event.target.value)}
                disabled={busy || robots.filter((robot) => robot.is_active).length === 0}
              >
                <option value="">Select a robot</option>
                {robots.filter((robot) => robot.is_active).map((robot) => (
                  <option key={robot.robot_id} value={robot.robot_id}>
                    {robot.name} — {robot.robot_id}
                  </option>
                ))}
              </select>
            </label>
            <label>
              Token expiry
              <select
                value={expiryMinutes}
                onChange={(event) => setExpiryMinutes(event.target.value)}
                disabled={busy}
              >
                <option value="15">15 minutes</option>
                <option value="30">30 minutes</option>
                <option value="60">1 hour</option>
                <option value="360">6 hours</option>
                <option value="1440">24 hours</option>
              </select>
            </label>
            <p className="muted">
              The token is single-use and is stored server-side only as a SHA-256 hash.
            </p>
            <button
              className="fleet-button"
              type="submit"
              disabled={busy || !selectedRobot || robots.every((robot) => !robot.is_active)}
            >
              {busy ? "Working…" : "Issue enrollment token"}
            </button>
          </form>

          {issuedToken && (
            <div className="fleet-token-result" role="region" aria-label="Issued enrollment token">
              <h3>Copy this token now</h3>
              <p className="fleet-warning">
                This plaintext token is shown once. Anyone who obtains it may enroll an Edge Agent
                against the selected robot until the token expires or is used. Do not share it in
                screenshots, tickets, or logs.
              </p>
              <textarea readOnly rows={3} value={issuedToken.token} aria-label="Enrollment token" />
              <button className="fleet-button" type="button" onClick={() => void copyToken()}>
                {copied ? "Copied" : "Copy token"}
              </button>
              <p className="muted">Expires: {dateLabel(issuedToken.expires_at)}</p>
              <p className="muted">Token ID: {issuedToken.token_id}</p>
            </div>
          )}
        </section>
      </div>
      )}

      {message && <p className="fleet-message" role="status">{message}</p>}
      {error && <p className="fleet-error" role="alert">{error}</p>}

      <section className="data-section">
        <div className="section-heading">
          <div>
            <p className="eyebrow">EDGE AGENTS</p>
            <h2>Enrolled agents</h2>
          </div>
          <span className="count">
            {loading ? "Loading…" : loadError ? "Unavailable" : `${edgeNodes.length} agents`}
          </span>
        </div>
        <p className="muted">
          A heartbeat timestamp is the last accepted heartbeat, not a guarantee that an agent is online now.
        </p>
        {!loading && !loadError && edgeNodes.length === 0 ? (
          <p className="empty">No Edge Agents are registered yet.</p>
        ) : edgeNodes.length > 0 ? (
          <div className="table-wrap">
            <table className="fleet-table">
              <thead>
                <tr>
                  <th>Agent</th>
                  <th>Status</th>
                  <th>Last heartbeat</th>
                  <th>Last accepted sequence</th>
                  <th>Edge node ID</th>
                </tr>
              </thead>
              <tbody>
                {edgeNodes.map((edge) => (
                  <tr key={edge.edge_node_id}>
                    <td>{edge.name}<br /><small>Robot: {edge.robot_id}</small></td>
                    <td>
                      <span className={`fleet-state ${edge.is_active ? "active" : "inactive"}`}>
                        {edge.is_active ? "Active / not revoked" : "Revoked"}
                      </span>
                    </td>
                    <td>{dateLabel(edge.last_heartbeat_at)}</td>
                    <td>{edge.last_event_sequence ?? "None recorded"}</td>
                    <td className="fleet-id">{edge.edge_node_id}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        ) : null}
      </section>

      <footer>
        Identity management supports observability and evidence collection. It does not automatically
        control, stop, block, or isolate robots.
      </footer>
    </main>
  );
}