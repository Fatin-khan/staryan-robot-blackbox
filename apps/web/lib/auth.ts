import { cookies } from "next/headers";
import { redirect } from "next/navigation";

const API_BASE =
  process.env.API_INTERNAL_URL?.replace(/\/$/, "") ?? "http://api:8000";

export async function requireAuthenticatedUser() {
  const cookieStore = await cookies();
  const token = cookieStore.get("staryan_session")?.value;

  if (!token) {
    redirect("/login");
  }

  try {
    const response = await fetch(`${API_BASE}/v1/auth/me`, {
      headers: { Authorization: `Bearer ${token}` },
      cache: "no-store",
    });

    if (!response.ok) {
      redirect("/login");
    }

    return await response.json();
  } catch (error) {
    // Preserve Next.js redirects; send other validation failures to login.
    if (
      error &&
      typeof error === "object" &&
      "digest" in error &&
      typeof error.digest === "string" &&
      error.digest.startsWith("NEXT_REDIRECT")
    ) {
      throw error;
    }

    redirect("/login");
  }
}