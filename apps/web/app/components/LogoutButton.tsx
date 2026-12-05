"use client";

import { useState } from "react";
import { useRouter } from "next/navigation";

export default function LogoutButton() {
  const router = useRouter();
  const [busy, setBusy] = useState(false);

  async function logout() {
    setBusy(true);

    try {
      const response = await fetch("/api/auth/logout", {
        method: "POST",
        cache: "no-store",
      });

      if (!response.ok) {
        throw new Error("Logout request failed.");
      }

      router.replace("/login");
      router.refresh();
    } catch {
      setBusy(false);
    }
  }

  return (
    <button
      className="app-nav-logout-button"
      type="button"
      onClick={logout}
      disabled={busy}
    >
      <svg
        className="app-nav-logout-icon"
        viewBox="0 0 24 24"
        fill="none"
        aria-hidden="true"
      >
        <path
          d="M10 17l5-5-5-5M15 12H3"
          stroke="currentColor"
          strokeWidth="1.7"
          strokeLinecap="round"
          strokeLinejoin="round"
        />
        <path
          d="M12 3h5a2 2 0 0 1 2 2v14a2 2 0 0 1-2 2h-5"
          stroke="currentColor"
          strokeWidth="1.7"
          strokeLinecap="round"
          strokeLinejoin="round"
        />
      </svg>
      <span>{busy ? "Signing out..." : "Sign out"}</span>
      <span className="app-nav-logout-arrow" aria-hidden="true">↗</span>
    </button>
  );
}