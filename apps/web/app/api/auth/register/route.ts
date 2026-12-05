import { NextRequest, NextResponse } from "next/server";

const API_BASE =
  process.env.API_INTERNAL_URL?.replace(/\/$/, "") ?? "http://api:8000";

function formatRegistrationError(detail: unknown): string {
  if (typeof detail === "string") {
    return detail;
  }

  if (Array.isArray(detail)) {
    const messages = detail
      .map((item: unknown) => {
        if (!item || typeof item !== "object") {
          return null;
        }

        const error = item as { loc?: unknown; type?: unknown };
        const location = Array.isArray(error.loc) ? error.loc : [];
        const field = location.filter(
          (part): part is string => typeof part === "string",
        ).at(-1);

        if (field === "email") {
          return "Enter a valid email address.";
        }

        if (field === "password") {
          return "Use a password of 8-256 characters with at least one number and one symbol.";
        }

        return null;
      })
      .filter((message) => message !== null);

    if (messages.length > 0) {
      return [...new Set(messages)].join(" ");
    }
  }

  return "Registration failed. Please check your details and try again.";
}
export async function POST(request: NextRequest) {
  let body: unknown;

  try {
    body = await request.json();
  } catch {
    return NextResponse.json(
      { detail: "A valid JSON request body is required." },
      { status: 400 },
    );
  }

  try {
    const upstream = await fetch(`${API_BASE}/v1/auth/register`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
      cache: "no-store",
    });

    const result = await upstream.json().catch(() => ({
      detail: "Registration service returned an invalid response.",
    }));

    if (!upstream.ok) {
      return NextResponse.json(
        {
          detail: formatRegistrationError(result.detail),
        },
        { status: upstream.status },
      );
    }

    return NextResponse.json(
      {
        user_id: result.user_id,
        email: result.email,
        role: result.role,
      },
      { status: upstream.status },
    );
  } catch {
    return NextResponse.json(
      { detail: "Registration service is unavailable." },
      { status: 502 },
    );
  }
}