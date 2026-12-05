"use client";

import { FormEvent, useCallback, useEffect, useState } from "react";

type Role = "admin" | "analyst" | "viewer";

type ManagedUser = {
  user_id: string;
  email: string;
  role: Role;
  is_active: boolean;
  created_at: string;
};

function responseError(payload: unknown, fallback: string): string {
  if (payload && typeof payload === "object" && "detail" in payload) {
    const detail = (payload as { detail?: unknown }).detail;
    if (typeof detail === "string") return detail;
  }
  return fallback;
}

export default function UserManagementClient({
  currentUserId,
}: {
  currentUserId: string;
}) {
  const [users, setUsers] = useState<ManagedUser[]>([]);
  const [loading, setLoading] = useState(true);
  const [busy, setBusy] = useState(false);
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [newRole, setNewRole] = useState<"analyst" | "viewer">("analyst");
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");

  const loadUsers = useCallback(async () => {
    setLoading(true);
    setError("");

    try {
      const response = await fetch("/api/auth/users", { cache: "no-store" });
      const payload = await response.json().catch(() => null);

      if (!response.ok) {
        setError(responseError(payload, "Could not load user accounts."));
        return;
      }

      setUsers(Array.isArray(payload) ? payload as ManagedUser[] : []);
    } catch {
      setError("The user management service could not be reached.");
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadUsers();
  }, [loadUsers]);

  async function createAccount(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setError("");
    setNotice("");

    if (password.length < 8 || !/[0-9]/.test(password) ||
        !/[^A-Za-z0-9\s]/.test(password)) {
      setError("Use 8–256 characters with at least one number and one symbol.");
      return;
    }

    setBusy(true);
    let createdUserId: string | null = null;

    try {
      const registration = await fetch("/api/auth/register", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ email, password }),
      });
      const created = await registration.json().catch(() => null);

      if (!registration.ok) {
        setError(responseError(created, "Account creation failed."));
        return;
      }

      createdUserId = typeof created?.user_id === "string" ? created.user_id : null;
      if (!createdUserId) {
        setError("The account was created, but its identifier was not returned. Refresh the user list before retrying.");
        return;
      }

      if (newRole === "analyst") {
        const promotion = await fetch(
          `/api/auth/users/${encodeURIComponent(createdUserId)}/role`,
          {
            method: "PATCH",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ role: "analyst" }),
          },
        );
        const result = await promotion.json().catch(() => null);

        if (!promotion.ok) {
          setError(
            `The account was created with Viewer access, but assigning Analyst failed: ${
              responseError(result, "Role update failed.")
            } Refresh the list; the account has not been deleted.`,
          );
          await loadUsers();
          return;
        }
      }

      setEmail("");
      setPassword("");
      setNewRole("analyst");
      setNotice(`Created ${created.email} with ${newRole} access.`);
      await loadUsers();
    } catch {
      setError(
        createdUserId
          ? "The account may have been created. Refresh the user list before retrying to avoid a duplicate."
          : "The account service could not be reached. Check the user list before retrying.",
      );
      await loadUsers();
    } finally {
      setBusy(false);
    }
  }

  async function changeRole(user: ManagedUser, role: Role) {
    if (role === user.role) return;
    setError("");
    setNotice("");
    setBusy(true);

    try {
      const response = await fetch(
        `/api/auth/users/${encodeURIComponent(user.user_id)}/role`,
        {
          method: "PATCH",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ role }),
        },
      );
      const payload = await response.json().catch(() => null);

      if (!response.ok) {
        setError(responseError(payload, "Role update failed."));
        return;
      }

      setNotice(`Updated ${user.email} to ${role}.`);
      await loadUsers();
    } catch {
      setError("The role update could not be completed.");
    } finally {
      setBusy(false);
    }
  }

  async function deactivate(user: ManagedUser) {
    if (!window.confirm(`Deactivate ${user.email}? They will no longer be able to sign in.`)) {
      return;
    }

    setError("");
    setNotice("");
    setBusy(true);

    try {
      const response = await fetch(
        `/api/auth/users/${encodeURIComponent(user.user_id)}/deactivate`,
        { method: "POST" },
      );
      const payload = await response.json().catch(() => null);

      if (!response.ok) {
        setError(responseError(payload, "Account deactivation failed."));
        return;
      }

      setNotice(`Deactivated ${user.email}.`);
      await loadUsers();
    } catch {
      setError("The account deactivation could not be completed.");
    } finally {
      setBusy(false);
    }
  }

  const activeCount = users.filter((user) => user.is_active).length;

  return (
    <main className="user-admin-page">
      <header className="user-admin-header">
        <div>
          <p className="user-admin-eyebrow">ACCESS CONTROL</p>
          <h1>User management</h1>
          <p className="user-admin-subtitle">
            Create accounts, assign operational roles, and manage access.
            Role changes and deactivations are recorded by the API audit log.
          </p>
        </div>
        <button className="user-admin-refresh" type="button" onClick={() => void loadUsers()} disabled={loading || busy}>
          Refresh list
        </button>
      </header>

      <section className="user-admin-stats" aria-label="Account summary">
        <div className="user-admin-stat">
          <span>Total accounts</span>
          <strong>{users.length}</strong>
        </div>
        <div className="user-admin-stat">
          <span>Active accounts</span>
          <strong>{activeCount}</strong>
        </div>
        <div className="user-admin-stat">
          <span>Analysts</span>
          <strong>{users.filter((user) => user.role === "analyst" && user.is_active).length}</strong>
        </div>
        <div className="user-admin-stat">
          <span>Viewers</span>
          <strong>{users.filter((user) => user.role === "viewer" && user.is_active).length}</strong>
        </div>
      </section>

      {error && <div className="user-admin-message error" role="alert">{error}</div>}
      {notice && <div className="user-admin-message success" role="status">{notice}</div>}

      <section className="user-admin-panel">
        <div className="user-admin-panel-heading">
          <div>
            <h2>Create an account</h2>
            <p>New accounts are registered as Viewer first. Analyst access is then assigned through the audited role endpoint.</p>
          </div>
        </div>

        <form className="user-admin-create-form" onSubmit={createAccount}>
          <label>
            <span>Email address</span>
            <input
              type="email"
              autoComplete="off"
              required
              minLength={3}
              maxLength={254}
              value={email}
              onChange={(event) => setEmail(event.target.value)}
              placeholder="person@company.com"
            />
          </label>
          <label>
            <span>Initial password</span>
            <input
              type="password"
              autoComplete="new-password"
              required
              minLength={8}
              maxLength={256}
              value={password}
              onChange={(event) => setPassword(event.target.value)}
              placeholder="8+ characters, number and symbol"
            />
          </label>
          <label>
            <span>Role</span>
            <select value={newRole} onChange={(event) => setNewRole(event.target.value as "analyst" | "viewer")}>
              <option value="analyst">Analyst</option>
              <option value="viewer">Viewer</option>
            </select>
          </label>
          <button className="user-admin-primary" type="submit" disabled={busy}>
            {busy ? "Working…" : "Create account"}
          </button>
        </form>
      </section>

      <section className="user-admin-panel">
        <div className="user-admin-panel-heading">
          <div>
            <h2>Accounts</h2>
            <p>Administrators are protected from role changes and deactivation in this screen.</p>
          </div>
          <span className="user-admin-count">{users.length} total</span>
        </div>

        {loading ? (
          <p className="user-admin-empty">Loading accounts…</p>
        ) : users.length === 0 ? (
          <p className="user-admin-empty">No accounts were returned.</p>
        ) : (
          <div className="user-admin-table-wrap">
            <table className="user-admin-table">
              <thead>
                <tr>
                  <th>Account</th>
                  <th>Role</th>
                  <th>Status</th>
                  <th>Created</th>
                  <th>Actions</th>
                </tr>
              </thead>
              <tbody>
                {users.map((user) => {
                  const protectedAdmin = user.role === "admin";
                  return (
                    <tr key={user.user_id}>
                      <td>
                        <span className="user-admin-email">{user.email}</span>
                        {user.user_id === currentUserId && <span className="user-admin-you">YOU</span>}
                      </td>
                      <td>
                        <span className={`user-admin-role role-${user.role}`}>{user.role}</span>
                      </td>
                      <td>
                        <span className={`user-admin-status ${user.is_active ? "active" : "inactive"}`}>
                          {user.is_active ? "Active" : "Inactive"}
                        </span>
                      </td>
                      <td>{user.created_at ? new Date(user.created_at).toLocaleString() : "—"}</td>
                      <td>
                        {protectedAdmin ? (
                          <span className="user-admin-protected">Protected</span>
                        ) : !user.is_active ? (
                          <span className="user-admin-protected">Deactivated</span>
                        ) : (
                          <div className="user-admin-actions">
                            <label className="user-admin-role-control">
                              <span className="sr-only">Change role for {user.email}</span>
                              <select
                                aria-label={`Role for ${user.email}`}
                                value={user.role}
                                disabled={busy}
                                onChange={(event) => void changeRole(user, event.target.value as Role)}
                              >
                                <option value="analyst">Analyst</option>
                                <option value="viewer">Viewer</option>
                              </select>
                            </label>
                            <button
                              className="user-admin-danger"
                              type="button"
                              disabled={busy}
                              onClick={() => void deactivate(user)}
                            >
                              Deactivate
                            </button>
                          </div>
                        )}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </section>
    </main>
  );
}