import { NextRequest, NextResponse } from "next/server";

const API_BASE =
  process.env.API_INTERNAL_URL?.replace(/\/$/, "") ?? "http://api:8000";

type Context = { params: Promise<{ path: string[] }> };

async function forward(
  request: NextRequest,
  context: Context,
  method: "GET" | "POST" | "PATCH",
) {
  const token = request.cookies.get("staryan_session")?.value;
  if (!token) {
    return NextResponse.json(
      { detail: "Authentication required." },
      { status: 401 },
    );
  }

  const { path } = await context.params;
  if (!path.length || path.some((part) => !part || part === "." || part === "..")) {
    return NextResponse.json({ detail: "Invalid incident API path." }, { status: 400 });
  }

  const target = `${API_BASE}/v1/incidents/${path.map(encodeURIComponent).join("/")}${request.nextUrl.search}`;
  try {
    const headers: Record<string, string> = {
      Authorization: `Bearer ${token}`,
      Accept: "application/json",
    };
    let body: string | undefined;
    if (method !== "GET") {
      headers["Content-Type"] = "application/json";
      body = await request.text();
    }

    const upstream = await fetch(target, {
      method,
      headers,
      body,
      cache: "no-store",
    });
    return new NextResponse(await upstream.text(), {
      status: upstream.status,
      headers: {
        "Content-Type": upstream.headers.get("content-type") ?? "application/json",
        "Cache-Control": "no-store",
      },
    });
  } catch {
    return NextResponse.json(
      { detail: "Incident API is unavailable." },
      { status: 502 },
    );
  }
}

export async function GET(request: NextRequest, context: Context) {
  return forward(request, context, "GET");
}
export async function POST(request: NextRequest, context: Context) {
  return forward(request, context, "POST");
}
export async function PATCH(request: NextRequest, context: Context) {
  return forward(request, context, "PATCH");
}