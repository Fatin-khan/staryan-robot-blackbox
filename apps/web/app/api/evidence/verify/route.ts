import { NextRequest, NextResponse } from "next/server";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

const API_BASE =
  process.env.API_INTERNAL_URL?.replace(/\/$/, "") ?? "http://api:8000";

export async function POST(request: NextRequest) {
  const token = request.cookies.get("staryan_session")?.value;

  if (!token) {
    return NextResponse.json(
      { detail: "Authentication required." },
      { status: 401 },
    );
  }

  const body = await request.arrayBuffer();

  try {
    const upstream = await fetch(`${API_BASE}/v1/evidence/verify`, {
      method: "POST",
      headers: {
        "Content-Type": "application/zip",
        Authorization: `Bearer ${token}`,
      },
      body,
      cache: "no-store",
    });

    const responseBody = await upstream.arrayBuffer();

    return new Response(responseBody, {
      status: upstream.status,
      headers: {
        "Content-Type":
          upstream.headers.get("content-type") ?? "application/json",
        "Cache-Control": "no-store",
      },
    });
  } catch {
    return NextResponse.json(
      { detail: "The evidence verification API is unavailable." },
      { status: 502 },
    );
  }
}