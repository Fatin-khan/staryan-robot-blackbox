import { NextRequest, NextResponse } from "next/server";

const API_BASE =
  process.env.API_INTERNAL_URL?.replace(/\/$/, "") ?? "http://api:8000";

export async function GET(request: NextRequest) {
  const token = request.cookies.get("staryan_session")?.value;

  if (!token) {
    return NextResponse.json({ authenticated: false }, { status: 401 });
  }

  try {
    const upstream = await fetch(`${API_BASE}/v1/auth/me`, {
      headers: { Authorization: `Bearer ${token}` },
      cache: "no-store",
    });

    if (!upstream.ok) {
      const response = NextResponse.json(
        { authenticated: false },
        { status: 401 },
      );
      response.cookies.set("staryan_session", "", {
        httpOnly: true,
        secure: process.env.NODE_ENV === "production",
        sameSite: "lax",
        path: "/",
        maxAge: 0,
      });
      return response;
    }

    return NextResponse.json({
      authenticated: true,
      user: await upstream.json(),
    });
  } catch {
    return NextResponse.json(
      { detail: "Authentication service is unavailable." },
      { status: 502 },
    );
  }
}