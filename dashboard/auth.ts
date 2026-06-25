import crypto from "crypto"
import NextAuth from "next-auth"
import Google from "next-auth/providers/google"
import GitHub from "next-auth/providers/github"
import Credentials from "next-auth/providers/credentials"

const providers = []

if (process.env.GOOGLE_CLIENT_ID && process.env.GOOGLE_CLIENT_SECRET) {
  providers.push(
    Google({
      clientId: process.env.GOOGLE_CLIENT_ID,
      clientSecret: process.env.GOOGLE_CLIENT_SECRET,
    })
  )
}

if (process.env.GITHUB_CLIENT_ID && process.env.GITHUB_CLIENT_SECRET) {
  providers.push(
    GitHub({
      clientId: process.env.GITHUB_CLIENT_ID,
      clientSecret: process.env.GITHUB_CLIENT_SECRET,
    })
  )
}

// Email + password credentials provider.  Users are configured via env vars.
providers.push(
  Credentials({
    id: "credentials",
    name: "Email & Password",
    credentials: {
      email: { label: "Email", type: "email" },
      password: { label: "Password", type: "password" },
    },
    async authorize(credentials) {
      const email = (credentials?.email as string || "").trim()
      const password = credentials?.password as string || ""

      let users: { email: string; password: string; name?: string }[]
      try {
        users = process.env.DASHBOARD_AUTH_USERS
          ? JSON.parse(process.env.DASHBOARD_AUTH_USERS)
          : [
              {
                email: process.env.DASHBOARD_AUTH_EMAIL || "admin@sentinel.local",
                password: process.env.DASHBOARD_AUTH_PASSWORD || "sentinel",
                name: "Admin",
              },
            ]
      } catch {
        users = [{ email: "admin@sentinel.local", password: "sentinel", name: "Admin" }]
      }

      for (const user of users) {
        if (user.email.toLowerCase() !== email.toLowerCase()) continue
        const a = Buffer.from(user.password)
        const b = Buffer.from(password)
        const maxLen = Math.max(a.length, b.length)
        const bufA = Buffer.alloc(maxLen)
        a.copy(bufA)
        const bufB = Buffer.alloc(maxLen)
        b.copy(bufB)
        if (crypto.timingSafeEqual(bufA, bufB)) {
          return { id: user.email, email: user.email, name: user.name || "Admin" }
        }
      }
      return null
    },
  })
)

export const { handlers, auth, signIn, signOut } = NextAuth({
  trustHost: true,
  providers,
  session: {
    strategy: "jwt",
  },
  pages: {
    signIn: "/login",
  },
  callbacks: {
    authorized({ auth, request }) {
      const { pathname } = request.nextUrl

      // Always allow auth API routes and the login page itself.
      if (pathname.startsWith("/api/auth") || pathname === "/login") {
        return true
      }

      return !!auth
    },
    session({ session, token }) {
      if (token.sub && session.user) {
        session.user.id = token.sub
      }
      if (token.email && session.user) {
        session.user.email = token.email
      }
      if (token.name && session.user) {
        session.user.name = token.name
      }
      return session
    },
    jwt({ token, user }) {
      if (user) {
        token.sub = user.id
        token.email = user.email
        token.name = user.name
      }
      return token
    },
  },
})
