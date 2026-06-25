"use client";

import Link from "next/link";
import { usePathname } from "next/navigation";
import { UserButton } from "@clerk/nextjs";

const LINKS: { href: string; label: string }[] = [
  { href: "/alerts", label: "Alerts" },
  { href: "/services", label: "Services" },
  { href: "/graph", label: "Graph" },
  { href: "/simulator", label: "Simulator" },
  { href: "/reports", label: "Reports" },
  { href: "/policies", label: "Policies" },
  { href: "/suppressions", label: "Suppressions" },
  { href: "/kpis", label: "KPIs" },
  { href: "/billing", label: "Billing" },
];

export function NavBar() {
  const pathname = usePathname() ?? "/";

  // Auth pages render their own centered Clerk card — no app chrome there.
  if (pathname.startsWith("/sign-in") || pathname.startsWith("/sign-up")) {
    return null;
  }

  return (
    <nav className="border-b border-slate-800 bg-slate-900/50 backdrop-blur">
      <div className="max-w-7xl mx-auto px-4 h-14 flex items-center gap-6">
        <Link
          href="/dashboard"
          className="font-bold text-lg tracking-tight text-emerald-400"
        >
          Sentinel
        </Link>
        <ul className="flex items-center gap-4" role="list">
          {LINKS.map((l) => {
            const active =
              pathname === l.href || pathname.startsWith(`${l.href}/`);
            return (
              <li key={l.href}>
                <Link
                  href={l.href}
                  aria-current={active ? "page" : undefined}
                  className={`text-sm transition ${
                    active
                      ? "text-emerald-400"
                      : "text-slate-400 hover:text-slate-100"
                  }`}
                >
                  {l.label}
                </Link>
              </li>
            );
          })}
        </ul>
        <div className="ml-auto flex items-center gap-3">
          <UserButton />
        </div>
      </div>
    </nav>
  );
}
