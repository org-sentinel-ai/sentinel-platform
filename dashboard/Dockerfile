# Build stage
FROM node:22-alpine AS builder
RUN apk add --no-cache libc6-compat
WORKDIR /app
COPY package.json pnpm-lock.yaml* ./
# Lockfile lives at the repo root (workspace), not in dashboard/. Without it
# in this build context we cannot use --frozen-lockfile; fall back to a normal
# resolve. Pin pnpm@9 to avoid v10's `ERR_PNPM_IGNORED_BUILDS` strict check
# (sharp/core-js/unrs-resolver postinstall) which we do want to run.
RUN npm install -g pnpm@9 && pnpm install --no-frozen-lockfile
COPY . .
ENV NEXT_TELEMETRY_DISABLED=1
RUN pnpm build

# Runtime stage
FROM node:22-alpine AS runner
WORKDIR /app
ENV NODE_ENV=production
ENV NEXT_TELEMETRY_DISABLED=1
COPY --from=builder /app/public ./public
COPY --from=builder /app/.next/standalone ./
COPY --from=builder /app/.next/static ./.next/static
EXPOSE 3000
ENV PORT=3000
ENV HOSTNAME="0.0.0.0"
CMD ["node", "server.js"]
