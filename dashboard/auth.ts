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

// Dev fallback credentials provider — only active when OAuth is not configured.
providers.push(
  Credentials({
    id: "dev-admin",
    name: "Dev Admin",
    credentials: {
      token: { label: "Token", type: "hidden" },
    },
    async authorize() {
      if (process.env.NODE_ENV === "production") return null
      return {
        id: "admin",
        name: "Admin",
        email: "admin@sentinel.local",
      }
    },
  })
)

export const { handlers, auth, signIn, signOut } = NextAuth({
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
