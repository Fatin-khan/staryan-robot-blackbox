"use client";

import { useRouter } from "next/navigation";
import { useState, type FormEvent } from "react";

type SourceKind = "telemetry" | "security_event";

export default function IncidentEvidenceLinks({
  incidentId,
}: {
  incidentId: string;
}) {
  const router = useRouter();
  const [alertId, setAlertId] = useState("");
  const [alertSource, setAlertSource] = useState<SourceKind>("security_event");
  const [eventId, setEventId] = useState("");
  const [eventSource, setEventSource] = useState<SourceKind>("security_event");
  const [busy, setBusy] = useState("");
  const [error, setError] = useState("");
  const [success, setSuccess] = useState("");

  async function linkRecord(
    event: FormEvent<HTMLFormElement>,
    kind: "alerts" | "events",
  ) {
    event.preventDefault();
    setError("");
    setSuccess("");

    const id = kind === "alerts" ? alertId.trim() : eventId.trim();
    const sourceKind = kind === "alerts" ? alertSource : eventSource;

    if (!id) {
      setError(`Enter an existing ${kind === "alerts" ? "alert" : "source event"} ID.`);
      return;
    }

    setBusy(kind);
    try {
      const response = await fetch(
        `/api/incidents/${encodeURIComponent(incidentId)}/${kind}`,
        {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify(
            kind === "alerts"
              ? { source_kind: sourceKind, alert_id: id }
              : { source_kind: sourceKind, event_id: id },
          ),
        },
      );

      const data = await response.json().catch(() => ({}));
      if (!response.ok) {
        throw new Error(
          typeof data.detail === "string"
            ? data.detail
            : `Link request failed (HTTP ${response.status}).`,
        );
      }

      if (kind === "alerts") setAlertId("");
      else setEventId("");

      setSuccess(`${kind === "alerts" ? "Alert" : "Source event"} linked successfully.`);
      router.refresh();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not link record.");
    } finally {
      setBusy("");
    }
  }

  return (
    <section className="trace-panel">
      <h3>Link investigation evidence</h3>
      <p className="empty">
        Associate existing records with this incident using their exact IDs.
      </p>

      <div className="incident-evidence-forms">
      <form className="incident-form incident-evidence-form" onSubmit={(event) => linkRecord(event, "alerts")}>
        <h4>Link an alert</h4>
        <label>
          Alert source
          <select value={alertSource} onChange={(event) => setAlertSource(event.target.value as SourceKind)} disabled={Boolean(busy)}>
            <option value="security_event">Security event alert</option>
            <option value="telemetry">Telemetry alert</option>
          </select>
        </label>
        <label>
          Alert ID
          <input value={alertId} onChange={(event) => setAlertId(event.target.value)} placeholder="Existing alert ID" required disabled={Boolean(busy)} />
        </label>
        <button className="incident-button" type="submit" disabled={Boolean(busy)}>
          {busy === "alerts" ? "Linking alert..." : "Link alert"}
        </button>
      </form>

      <form className="incident-form incident-evidence-form" onSubmit={(event) => linkRecord(event, "events")}>
        <h4>Link a source event</h4>
        <label>
          Event source
          <select value={eventSource} onChange={(event) => setEventSource(event.target.value as SourceKind)} disabled={Boolean(busy)}>
            <option value="security_event">Security event</option>
            <option value="telemetry">Telemetry event</option>
          </select>
        </label>
        <label>
          Source event ID
          <input value={eventId} onChange={(event) => setEventId(event.target.value)} placeholder="Existing source event ID" required disabled={Boolean(busy)} />
        </label>
        <button className="incident-button" type="submit" disabled={Boolean(busy)}>
          {busy === "events" ? "Linking event..." : "Link source event"}
        </button>
      </form>
      </div>

      {error && <p className="trace-error" role="alert">{error}</p>}
      {success && <p role="status">{success}</p>}
    </section>
  );
}