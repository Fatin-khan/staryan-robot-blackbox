import { NextRequest, NextResponse } from "next/server";

const API_BASE =
  process.env.API_INTERNAL_URL?.replace(/\/$/, "") ?? "http://api:8000";

export async function POST(
  request: NextRequest,
  context: { params: Promise<{ user_id: string }> },
) {
  const token = request.cookies.get("staryan_session")?.value;

  if (!token) {
    return NextResponse.json(
      { detail: "Authentication required." },
      { status: 401 },
    );
  }

  const { user_id } = await context.params;

  try {
    const upstream = await fetch(
      `${API_BASE}/v1/auth/users/${encodeURIComponent(user_id)}/deactivate`,
      {
        method: "POST",
        headers: {
          Authorization: `Bearer ${token}`,
          Accept: "application/json",
        },
        cache: "no-store",
      },
    );

    return new NextResponse(await upstream.text(), {
      status: upstream.status,
      headers: {
        "Content-Type": upstream.headers.get("content-type") ?? "application/json",
        "Cache-Control": "no-store",
      },
    });
  } catch {
    return NextResponse.json(
      { detail: "User management service is unavailable." },
      { status: 502 },
    );
  }
}