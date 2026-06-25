import { ClerkProvider } from "@clerk/nextjs";
import { shadcn } from "@clerk/ui/themes";
import type { Metadata } from "next";
import "./globals.css";
import { QueryProvider } from "@/lib/query";
import { ToastProvider } from "@/components/Toast";
import { NavBar } from "@/components/NavBar";
import { Geist } from "next/font/google";
import { cn } from "@/lib/utils";

const geist = Geist({subsets:['latin'],variable:'--font-sans'});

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
    <html lang="en" className={cn("dark", geist.variable)}>
      <body className="min-h-screen">
        <ClerkProvider appearance={{ theme: shadcn }}>
          <QueryProvider>
          <ToastProvider>
          <NavBar />
          <main className="max-w-7xl mx-auto px-4 py-8">{children}</main>
          </ToastProvider>
          </QueryProvider>
        </ClerkProvider>
      </body>
    </html>
  );
}
