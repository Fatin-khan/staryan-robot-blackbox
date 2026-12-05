import { NextRequest, NextResponse } from "next/server";

type Context = {
  params: Promise<{ event_id: string }>;
};

const API_BASE =
  process.env.API_INTERNAL_URL?.replace(/\/$/, "") ?? "http://api:8000";

export async function GET(request: NextRequest, { params }: Context) {
  const token = request.cookies.get("staryan_session")?.value;

  if (!token) {
    return NextResponse.json(
      { detail: "Authentication required." },
      { status: 401 },
    );
  }

  const { event_id } = await params;

  try {
    const upstream = await fetch(
      `${API_BASE}/v1/security-events/${encodeURIComponent(event_id)}/evidence`,
      {
        headers: { Authorization: `Bearer ${token}` },
        cache: "no-store",
      },
    );

    if (!upstream.ok) {
      return NextResponse.json(
        {
          detail:
            upstream.status === 401
              ? "Authentication required."
              : upstream.status === 404
                ? "Security event not found."
                : "Evidence export failed.",
        },
        { status: upstream.status },
      );
    }

    const headers = new Headers();
    headers.set(
      "Content-Type",
      upstream.headers.get("content-type") ?? "application/zip",
    );
    headers.set(
      "Content-Disposition",
      upstream.headers.get("content-disposition") ??
        `attachment; filename="staryan-evidence-${event_id}.zip"`,
    );
    headers.set("Cache-Control", "no-store");

    return new Response(await upstream.arrayBuffer(), {
      status: 200,
      headers,
    });
  } catch {
    return NextResponse.json(
      { detail: "The evidence service is unavailable." },
      { status: 502 },
    );
  }
}