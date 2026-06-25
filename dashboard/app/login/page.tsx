import { auth, signIn } from "@/auth"
import { AuthError } from "next-auth"
import { redirect } from "next/navigation"

export default async function LoginPage(props: {
  searchParams: Promise<{ error?: string }>
}) {
  const searchParams = await props.searchParams
  const session = await auth()
  if (session) {
    redirect("/")
  }

  const oauthConfigured = !!(
    process.env.GOOGLE_CLIENT_ID &&
    process.env.GITHUB_CLIENT_ID
  )

  return (
    <div className="flex flex-col items-center justify-center min-h-[60vh] gap-6">
      <h1 className="text-2xl font-bold text-slate-100">Sign in to Sentinel</h1>
      {searchParams?.error && (
        <div className="bg-red-900/30 text-red-200 px-4 py-3 rounded-md text-sm max-w-sm text-center border border-red-800">
          Invalid email or password.
        </div>
      )}
      {!oauthConfigured && (
        <div className="bg-amber-900/30 text-amber-200 px-4 py-3 rounded-md text-sm max-w-sm text-center border border-amber-800">
          Credentials configured via DASHBOARD_AUTH_EMAIL / DASHBOARD_AUTH_PASSWORD.
        </div>
      )}
      <div className="flex flex-col gap-3 w-72">
        {oauthConfigured && (
          <>
            <form
              action={async () => {
                "use server"
                await signIn("google", { redirectTo: "/" })
              }}
            >
              <button
                type="submit"
                className="w-full px-4 py-2.5 rounded-md bg-slate-800 hover:bg-slate-700 text-slate-100 text-sm font-medium transition border border-slate-700"
              >
                Sign in with Google
              </button>
            </form>
            <form
              action={async () => {
                "use server"
                await signIn("github", { redirectTo: "/" })
              }}
            >
              <button
                type="submit"
                className="w-full px-4 py-2.5 rounded-md bg-slate-800 hover:bg-slate-700 text-slate-100 text-sm font-medium transition border border-slate-700"
              >
                Sign in with GitHub
              </button>
            </form>
          </>
        )}
        {!oauthConfigured && (
          <form
            action={async (formData: FormData) => {
              "use server"
              const email = (formData.get("email") as string) || ""
              const password = (formData.get("password") as string) || ""
              try {
                await signIn("credentials", { email, password, redirectTo: "/" })
              } catch (e) {
                if (e instanceof AuthError) {
                  redirect("/login?error=CredentialsSignin")
                }
                throw e
              }
            }}
            className="flex flex-col gap-3"
          >
            <input
              type="email"
              name="email"
              placeholder="Email"
              required
              className="w-full px-4 py-2.5 rounded-md bg-slate-800 text-slate-100 text-sm border border-slate-700 placeholder-slate-400"
            />
            <input
              type="password"
              name="password"
              placeholder="Password"
              required
              className="w-full px-4 py-2.5 rounded-md bg-slate-800 text-slate-100 text-sm border border-slate-700 placeholder-slate-400"
            />
            <button
              type="submit"
              className="w-full px-4 py-2.5 rounded-md bg-emerald-900/40 hover:bg-emerald-900/60 text-emerald-100 text-sm font-medium transition border border-emerald-800"
            >
              Sign in
            </button>
          </form>
        )}
      </div>
    </div>
  )
}
