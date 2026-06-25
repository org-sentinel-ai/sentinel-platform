# Build stage
FROM node:22-alpine AS builder
RUN apk add --no-cache libc6-compat
WORKDIR /app
COPY pnpm-workspace.yaml package.json pnpm-lock.yaml ./
COPY dashboard/ ./dashboard/
RUN npm install -g pnpm@9 && pnpm install --frozen-lockfile
ENV NEXT_TELEMETRY_DISABLED=1
# Next.js standalone bakes next.config rewrites at BUILD time, so the proxy
# target must be present now (the runtime env is too late). Default to the
# compose service name; override via build arg for other topologies.
ARG API_BASE_URL=http://control-plane:8080
ENV API_BASE_URL=${API_BASE_URL}
RUN pnpm --filter sentinel-dashboard build

# Runtime stage
FROM node:22-alpine AS runner
WORKDIR /app
ENV NODE_ENV=production
ENV NEXT_TELEMETRY_DISABLED=1
# Next.js standalone output in a pnpm monorepo nests under the package path,
# so server.js lives at /app/dashboard/server.js. Mirror that layout for the
# static + public assets the server resolves relative to itself.
COPY --from=builder /app/dashboard/.next/standalone ./
COPY --from=builder /app/dashboard/public ./dashboard/public
COPY --from=builder /app/dashboard/.next/static ./dashboard/.next/static
EXPOSE 3000
ENV PORT=3000
ENV HOSTNAME="0.0.0.0"
CMD ["node", "dashboard/server.js"]
