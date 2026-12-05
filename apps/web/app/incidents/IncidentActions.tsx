"use client";

import { useRouter } from "next/navigation";
import { useState, type FormEvent } from "react";

type Props = {
  incidentId?: string;
  status?: string;
};

const transitions: Record<string, string[]> = {
  open: ["acknowledged"],
  acknowledged: ["investigating", "resolved"],
  investigating: ["resolved"],
  resolved: ["investigating", "closed"],
  closed: [],
};

export default function IncidentActions({ incidentId, status }: Props) {
  const router = useRouter();
  const [title, setTitle] = useState("");
  const [description, setDescription] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");

  async function createIncident(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setBusy(true);
    setError("");
    try {
      const response = await fetch("/api/incidents", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ title, description }),
      });
      const data = await response.json();
      if (!response.ok) {
        throw new Error(data.detail ?? `Request failed (${response.status})`);
      }
      router.push(`/incidents/${encodeURIComponent(data.incident_id)}`);
      router.refresh();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not create incident.");
    } finally {
      setBusy(false);
    }
  }

  async function updateStatus(nextStatus: string) {
    if (!incidentId) return;
    setBusy(true);
    setError("");
    try {
      const response = await fetch(
        `/api/incidents/${encodeURIComponent(incidentId)}/status`,
        {
          method: "PATCH",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ status: nextStatus }),
        },
      );
      const data = await response.json();
      if (!response.ok) {
        throw new Error(data.detail ?? `Request failed (${response.status})`);
      }
      router.refresh();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not update status.");
    } finally {
      setBusy(false);
    }
  }

  if (incidentId && status) {
    const allowed = transitions[status] ?? [];
    return (
      <div>
        <div className="incident-actions">
          {allowed.map((next) => (
            <button
              className="incident-button"
              key={next}
              disabled={busy}
              onClick={() => updateStatus(next)}
              type="button"
            >
              {busy ? "Saving..." : `Mark ${next}`}
            </button>
          ))}
          {allowed.length === 0 && <span className="count">No further status transitions</span>}
        </div>
        {error && <p className="trace-error" role="alert">{error}</p>}
      </div>
    );
  }

  return (
    <form className="incident-form trace-panel" onSubmit={createIncident}>
      <h3>Create incident</h3>
      <label>
        Title
        <input
          maxLength={200}
          required
          value={title}
          onChange={(event) => setTitle(event.target.value)}
          placeholder="e.g. Investigate repeated safety violations"
        />
      </label>
      <label>
        Description
        <textarea
          maxLength={10000}
          rows={3}
          value={description}
          onChange={(event) => setDescription(event.target.value)}
          placeholder="Summarize what needs investigation."
        />
      </label>
      <button className="incident-button" disabled={busy} type="submit">
        {busy ? "Creating…" : "Create incident"}
      </button>
      {error && <p className="trace-error" role="alert">{error}</p>}
    </form>
  );
}