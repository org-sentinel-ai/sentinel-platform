import { ClerkProvider } from "@clerk/nextjs";
import { shadcn } from "@clerk/ui/themes";
import type { Metadata } from "next";
import "./globals.css";
import { QueryProvider } from "@/lib/query";
import { ToastProvider } from "@/components/Toast";
import { GeistSans } from "geist/font/sans";
import { cn } from "@/lib/utils";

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
    <html lang="en" className={cn("dark", GeistSans.variable)}>
      <body className="min-h-screen bg-background text-foreground">
        <ClerkProvider appearance={{ theme: shadcn }}>
          <QueryProvider>
          <ToastProvider>
          {children}
          </ToastProvider>
          </QueryProvider>
        </ClerkProvider>
      </body>
    </html>
  );
}
