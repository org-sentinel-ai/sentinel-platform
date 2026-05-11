# Sentinel Dashboard

Next.js 15 (App Router) front-end for the Sentinel control plane.

## Development

```bash
pnpm install
pnpm dev
```

The dev server runs on `http://localhost:3000` and proxies API calls to the control plane via the rewrite in `next.config.js`.

## OAuth / SSO Setup

The dashboard supports **NextAuth.js v5** (Auth.js) with Google and GitHub providers.

### 1. Generate a NextAuth secret

```bash
npx auth secret
```

Or generate your own random string and set it as `NEXTAUTH_SECRET`.

### 2. Configure environment variables

Create a `.env.local` file (or export the vars in your shell):

```bash
NEXTAUTH_SECRET=<random-secret>
NEXTAUTH_URL=http://localhost:3000
GOOGLE_CLIENT_ID=<google-oauth-client-id>
GOOGLE_CLIENT_SECRET=<google-oauth-client-secret>
GITHUB_CLIENT_ID=<github-oauth-app-client-id>
GITHUB_CLIENT_SECRET=<github-oauth-app-client-secret>
```

### 3. Register OAuth applications

**Google**
1. Go to [Google Cloud Console → APIs & Services → Credentials](https://console.cloud.google.com/apis/credentials).
2. Create an **OAuth 2.0 Client ID** (Web application).
3. Add `http://localhost:3000/api/auth/callback/google` to the authorized redirect URIs.
4. Copy the **Client ID** and **Client Secret** into `.env.local`.

**GitHub**
1. Go to **Settings → Developer settings → OAuth Apps** in GitHub.
2. Register a new OAuth application.
3. Set the **Authorization callback URL** to `http://localhost:3000/api/auth/callback/github`.
4. Copy the **Client ID** and **Client Secret** into `.env.local`.

### 4. Dev fallback (no OAuth)

If OAuth credentials are **not** provided, the dashboard automatically enables a **dev fallback**:

- The login page shows a **"Continue as Admin"** button instead of OAuth providers.
- The middleware does not enforce authentication.
- The control plane accepts the existing `X-Sentinel-User` header as a dev fallback.

This lets you run the full stack locally without configuring SSO.

## Incident-report PDFs

The dashboard supports two PDF rendering paths:

| Path | Renderer | When |
|---|---|---|
| **Client (default)** | `html2canvas` + `jsPDF` in the browser | Always available; raster output, no extra services needed |
| **Server (optional)** | WeasyPrint in `forensics/` | Real text selection, vector graphics, proper fonts |

To enable the server-side path:

```bash
NEXT_PUBLIC_USE_SERVER_PDF=true
NEXT_PUBLIC_FORENSICS_URL=http://localhost:8082   # default
```

When `NEXT_PUBLIC_USE_SERVER_PDF=true`, `generateIncidentPDFAuto` POSTs to
`${NEXT_PUBLIC_FORENSICS_URL}/v1/reports/pdf` and downloads the response
as a blob. If the forensics service returns `503` (WeasyPrint not
installed in that build), the dashboard transparently falls back to the
client-side renderer so the UI keeps working.

The forensics Docker image ships with Pango/Cairo preinstalled; running
the service directly via `pip install -r forensics/requirements.txt`
requires `libpango`, `libcairo`, and `libgdk-pixbuf` on the host.

## Build

```bash
pnpm build
```

The build outputs a standalone image configured in `next.config.js`.
