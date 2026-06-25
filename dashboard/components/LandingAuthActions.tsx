"use client";

import Link from "next/link";
import { useAuth } from "@clerk/nextjs";
import { Button } from "@/components/ui/button";

export function LandingAuthActions() {
  const { isLoaded, isSignedIn } = useAuth();

  if (!isLoaded) {
    return <div className="w-32" />;
  }

  if (isSignedIn) {
    return (
      <Button asChild variant="default" size="sm">
        <Link href="/dashboard">Dashboard</Link>
      </Button>
    );
  }

  return (
    <>
      <Link
        href="/sign-in"
        className="text-sm font-medium text-slate-300 transition hover:text-white"
      >
        Sign in
      </Link>
      <Button asChild size="sm">
        <Link href="/sign-up">Get started</Link>
      </Button>
    </>
  );
}
