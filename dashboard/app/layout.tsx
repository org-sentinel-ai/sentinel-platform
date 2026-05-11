import type { Metadata } from "next";
import "./globals.css";
import { QueryProvider } from "@/lib/query";
import { ToastProvider } from "@/components/Toast";
import { NavBar } from "@/components/NavBar";

export const metadata: Metadata = {
  title: "Sentinel — Runtime Security",
  description: "Detect what your dependencies actually do at runtime",
};

export default function RootLayout({
  children,
}: Readonly<{
  children: React.ReactNode;
}>) {
  return (
    <html lang="en">
      <body className="bg-slate-950 text-slate-100 min-h-screen">
        <QueryProvider>
          <ToastProvider>
            <NavBar />
            <main className="max-w-7xl mx-auto px-4 py-8">{children}</main>
          </ToastProvider>
        </QueryProvider>
      </body>
    </html>
  );
}
