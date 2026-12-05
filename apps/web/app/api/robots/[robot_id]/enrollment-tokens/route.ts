import { NextRequest, NextResponse } from "next/server";

const API_BASE =
  process.env.API_INTERNAL_URL?.replace(/\/$/, "") ?? "http://api:8000";

type RouteContext = {
  params: Promise<{ robot_id: string }>;
};

export async function POST(request: NextRequest, context: RouteContext) {
  const token = request.cookies.get("staryan_session")?.value;

  if (!token) {
    return NextResponse.json(
      { detail: "Authentication required." },
      { status: 401 },
    );
  }

  const { robot_id } = await context.params;

  if (!robot_id || robot_id.includes("/")) {
    return NextResponse.json(
      { detail: "Invalid robot ID." },
      { status: 400 },
    );
  }

  try {
    const upstream = await fetch(
      `${API_BASE}/v1/robots/${encodeURIComponent(robot_id)}/enrollment-tokens`,
      {
        method: "POST",
        headers: {
          Authorization: `Bearer ${token}`,
          Accept: "application/json",
          "Content-Type": "application/json",
        },
        body: await request.text(),
        cache: "no-store",
      },
    );

    return new NextResponse(await upstream.text(), {
      status: upstream.status,
      headers: {
        "Content-Type":
          upstream.headers.get("content-type") ?? "application/json",
        "Cache-Control": "no-store",
      },
    });
  } catch {
    return NextResponse.json(
      { detail: "Enrollment API is unavailable." },
      { status: 502 },
    );
  }
}