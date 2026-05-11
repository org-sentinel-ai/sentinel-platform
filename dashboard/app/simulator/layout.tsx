import type { Metadata } from "next";

export const metadata: Metadata = {
  title: "Sentinel — What-If Simulator",
};

export default function SimulatorLayout({
  children,
}: Readonly<{
  children: React.ReactNode;
}>) {
  return <>{children}</>;
}
