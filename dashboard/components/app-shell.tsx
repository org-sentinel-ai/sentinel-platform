"use client";

import { useEffect, useState } from "react";
import Link from "next/link";
import { usePathname } from "next/navigation";
import { UserButton } from "@clerk/nextjs";
import { cn } from "@/lib/utils";
import {
  LayoutDashboard,
  Bell,
  AlertTriangle,
  Boxes,
  Share2,
  BarChart3,
  ShieldCheck,
  BellOff,
  FlaskConical,
  FileText,
  CreditCard,
  Menu,
} from "lucide-react";

type NavItem = {
  href: string;
  label: string;
  icon: React.ComponentType<{ className?: string }>;
};

type NavSection = {
  label: string;
  items: NavItem[];
};

const SECTIONS: NavSection[] = [
  {
    label: "Overview",
    items: [{ href: "/dashboard", label: "Dashboard", icon: LayoutDashboard }],
  },
  {
    label: "Monitor",
    items: [
      { href: "/alerts", label: "Alerts", icon: Bell },
      { href: "/services", label: "Services", icon: Boxes },
      { href: "/graph", label: "Graph", icon: Share2 },
      { href: "/kpis", label: "KPIs", icon: BarChart3 },
    ],
  },
  {
    label: "Manage",
    items: [
      { href: "/policies", label: "Policies", icon: ShieldCheck },
      { href: "/suppressions", label: "Suppressions", icon: BellOff },
      { href: "/simulator", label: "Simulator", icon: FlaskConical },
      { href: "/reports", label: "Reports", icon: FileText },
      { href: "/billing", label: "Billing", icon: CreditCard },
    ],
  },
];

function NavLink({ item, active, onClick }: { item: NavItem; active: boolean; onClick?: () => void }) {
  const Icon = item.icon;
  return (
    <Link
      href={item.href}
      onClick={onClick}
      className={cn(
        "flex items-center gap-3 rounded-md px-3 py-2 text-sm font-medium transition-colors",
        active
          ? "bg-primary/10 text-primary"
          : "text-muted-foreground hover:bg-muted/50 hover:text-foreground"
      )}
    >
      <Icon className="h-4 w-4 shrink-0" />
      {item.label}
    </Link>
  );
}

function Sidebar({ open, onClose }: { open: boolean; onClose: () => void }) {
  const pathname = usePathname();

  // Close mobile sidebar on route change
  useEffect(() => {
    onClose();
  }, [pathname, onClose]);

  const sidebar = (
    <aside className="flex h-full w-64 flex-col border-r border-border bg-card">
      {/* Logo */}
      <div className="flex h-14 items-center gap-2 border-b border-border px-4">
        <ShieldCheck className="h-5 w-5 text-emerald-400" />
        <Link href="/dashboard" className="font-bold text-lg tracking-tight text-emerald-400">
          Sentinel
        </Link>
      </div>

      {/* Nav */}
      <nav className="flex-1 overflow-y-auto p-3 space-y-6">
        {SECTIONS.map((section) => (
          <div key={section.label}>
            <p className="mb-1 px-3 text-xs font-semibold uppercase tracking-wider text-muted-foreground/60">
              {section.label}
            </p>
            <div className="space-y-0.5">
              {section.items.map((item) => {
                const active =
                  pathname === item.href || pathname.startsWith(item.href + "/");
                return (
                  <NavLink key={item.href} item={item} active={active} onClick={onClose} />
                );
              })}
            </div>
          </div>
        ))}
      </nav>

      {/* Footer / User */}
      <div className="border-t border-border p-3">
        <UserButton showName />
      </div>
    </aside>
  );

  return (
    <>
      {/* Desktop sidebar */}
      <div className="hidden md:fixed md:inset-y-0 md:flex">{sidebar}</div>

      {/* Mobile sidebar + backdrop */}
      {open && (
        <div className="fixed inset-0 z-50 md:hidden">
          <div
            className="fixed inset-0 bg-black/60 backdrop-blur-sm"
            onClick={onClose}
          />
          <div className="fixed inset-y-0 left-0 z-50 animate-in slide-in-from-left">{sidebar}</div>
        </div>
      )}
    </>
  );
}

function currentPageLabel(pathname: string): string {
  const path = pathname === "/dashboard" ? "" : pathname.replace(/^\//, "");
  if (!path) return "Dashboard";
  const sections = SECTIONS.flatMap((s) => s.items);
  const found = sections.find(
    (i) => i.href === `/${path}` || i.href === `/${path.split("/")[0]}`
  );
  return found?.label ?? "Dashboard";
}

export function AppShell({ children }: { children: React.ReactNode }) {
  const [sidebarOpen, setSidebarOpen] = useState(false);
  const pathname = usePathname();

  return (
    <div className="min-h-screen bg-background">
      <Sidebar open={sidebarOpen} onClose={() => setSidebarOpen(false)} />

      {/* Main column */}
      <div className="md:pl-64">
        {/* Top bar */}
        <header className="sticky top-0 z-30 flex h-14 items-center gap-4 border-b border-border bg-background/80 px-4 backdrop-blur">
          <button
            className="-ml-1 flex h-8 w-8 items-center justify-center rounded-md text-muted-foreground hover:bg-muted/50 hover:text-foreground md:hidden"
            onClick={() => setSidebarOpen(true)}
            aria-label="Open sidebar"
          >
            <Menu className="h-5 w-5" />
          </button>
          <h1 className="text-sm font-medium text-foreground">
            {currentPageLabel(pathname)}
          </h1>
        </header>

        {/* Content */}
        <main className="mx-auto max-w-7xl p-6 md:p-8">{children}</main>
      </div>
    </div>
  );
}
