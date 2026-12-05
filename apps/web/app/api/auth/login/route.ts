import { NextRequest, NextResponse } from "next/server";

const API_BASE =
  process.env.API_INTERNAL_URL?.replace(/\/$/, "") ?? "http://api:8000";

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
    const upstream = await fetch(`${API_BASE}/v1/auth/login`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
      cache: "no-store",
    });

    const result = await upstream.json().catch(() => ({
      detail: "Authentication service returned an invalid response.",
    }));

    if (!upstream.ok) {
      return NextResponse.json(
        { detail: result.detail ?? "Sign-in failed." },
        { status: upstream.status },
      );
    }

    if (typeof result.access_token !== "string") {
      return NextResponse.json(
        { detail: "Authentication service did not return a session token." },
        { status: 502 },
      );
    }

    const response = NextResponse.json({ ok: true });
    response.cookies.set("staryan_session", result.access_token, {
      httpOnly: true,
      secure: process.env.NODE_ENV === "production",
      sameSite: "lax",
      path: "/",
      maxAge: 60 * 60 * 8,
    });

    return response;
  } catch {
    return NextResponse.json(
      { detail: "Authentication service is unavailable." },
      { status: 502 },
    );
  }
}