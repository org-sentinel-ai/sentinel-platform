/** @type {import('next').NextConfig} */
const nextConfig = {
  // The dashboard ships as a standalone server image (see dashboard
  // Dockerfile, which copies .next/standalone).
  output: "standalone",
  // `next lint` runs as its own CI step (best-effort); don't also fail the
  // production build on lint findings.
  eslint: { ignoreDuringBuilds: true },
};

export default nextConfig;
