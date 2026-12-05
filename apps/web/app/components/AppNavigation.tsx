"use client";

import { useEffect, useState } from "react";
import Link from "next/link";
import { usePathname } from "next/navigation";
import LogoutButton from "./LogoutButton";

type SessionUser = {
  role?: string;
};

const links = [
  { href: "/", label: "Overview", code: "OV" },
  { href: "/robots", label: "Robots", code: "RB", adminOnly: true },
  { href: "/users", label: "Users", code: "US", adminOnly: true },
  { href: "/alerts", label: "Alerts", code: "AL" },
  { href: "/incidents", label: "Incidents", code: "IN" },
];

export default function AppNavigation() {
  const pathname = usePathname();
  const [role, setRole] = useState<string | null>(null);

  useEffect(() => {
    let cancelled = false;

    async function loadSession() {
      setRole(null);

      try {
        const response = await fetch("/api/auth/session", {
          cache: "no-store",
        });

        if (!response.ok) {
          if (!cancelled) setRole(null);
          return;
        }

        const session = await response.json();
        const user = session?.user as SessionUser | undefined;

        if (!cancelled) {
          setRole(
            session?.authenticated === true && typeof user?.role === "string"
              ? user.role.toLowerCase()
              : null,
          );
        }
      } catch {
        if (!cancelled) setRole(null);
      }
    }

    void loadSession();

    return () => {
      cancelled = true;
    };
  }, [pathname]);

  if (
    pathname === "/login" ||
    pathname.startsWith("/login/") ||
    pathname === "/register" ||
    pathname.startsWith("/register/")
  ) {
    return null;
  }

  const visibleLinks = links.filter(
    (link) => !("adminOnly" in link && link.adminOnly) || role === "admin",
  );

  return (
    <aside className="app-nav-wrap">
      <nav className="app-nav" aria-label="Main navigation">
        <Link className="app-nav-brand" href="/" aria-label="Staryan overview">
          <span className="app-nav-mark" aria-hidden="true">S</span>
          <span className="app-nav-brand-copy">
            <span className="app-nav-brand-name">STARYAN</span>
            <span className="app-nav-brand-muted">ROBOT BLACKBOX</span>
          </span>
        </Link>

        <div className="app-nav-section-label">WORKSPACE</div>

        <div className="app-nav-links">
          {visibleLinks.map((link) => {
            const active =
              link.href === "/"
                ? pathname === "/"
                : pathname === link.href || pathname.startsWith(`${link.href}/`);

            return (
              <Link
                key={link.href}
                href={link.href}
                className={`app-nav-link${active ? " active" : ""}`}
                aria-current={active ? "page" : undefined}
              >
                <span className="app-nav-link-code" aria-hidden="true">
                  {link.code}
                </span>
                <span>{link.label}</span>
                {link.href === "/alerts" && (
                  <span className="app-nav-link-indicator" aria-hidden="true" />
                )}
              </Link>
            );
          })}
        </div>

        <div className="app-nav-spacer" />
        <div className="app-nav-logout">
          <LogoutButton />
        </div>

        <div className="app-nav-footer">
          <span className="app-nav-footer-mark" aria-hidden="true" />
          <div>
            <span className="app-nav-footer-title">LOCAL-FIRST SECURITY</span>
            <span className="app-nav-footer-copy">Observe · Record · Verify</span>
          </div>
        </div>
      </nav>
    </aside>
  );
}