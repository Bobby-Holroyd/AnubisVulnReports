import { useState, type FormEvent } from 'react'
import { useAuth } from '../auth'
import { ApiError } from '../api'
import { BrandMark } from '../components/Brand'

export function LoginPage() {
  const { login } = useAuth()
  const [username, setUsername] = useState('')
  const [password, setPassword] = useState('')
  const [error, setError] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)

  const submit = async (event: FormEvent) => {
    event.preventDefault()
    setError(null)
    if (!username.trim() || !password) {
      setError('Enter your username and password.')
      return
    }
    setBusy(true)
    try {
      await login(username.trim(), password)
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Unable to sign in. Try again.')
    } finally {
      setBusy(false)
    }
  }

  return (
    <div className="login-page">
      <section className="login-card card" aria-labelledby="login-title">
        <div className="login-brand">
          <BrandMark size={54} />
          <div>
            <h1 id="login-title">Anubis</h1>
            <p className="muted">Nessus report consolidation, enriched vulnerability risk and tag-scoped reporting for mortgage-broker estates.</p>
          </div>
        </div>
        <form onSubmit={submit} className="stack" noValidate>
          <div className="field">
            <label htmlFor="username">Username</label>
            <input
              id="username"
              name="username"
              autoComplete="username"
              autoCapitalize="none"
              spellCheck={false}
              value={username}
              onChange={(e) => setUsername(e.target.value)}
              aria-describedby={error ? 'login-error' : undefined}
              required
            />
          </div>
          <div className="field">
            <label htmlFor="password">Password</label>
            <input
              id="password"
              name="password"
              type="password"
              autoComplete="current-password"
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              aria-describedby={error ? 'login-error' : undefined}
              required
            />
          </div>
          {error && (
            <div id="login-error" className="alert error" role="alert">{error}</div>
          )}
          <button type="submit" className="btn primary wide" disabled={busy}>
            {busy ? 'Signing in…' : 'Sign in'}
          </button>
        </form>
        <div className="login-notes">
          <h2 className="small-heading">Local accounts only</h2>
          <p className="small muted">
            Passwords are hashed with Argon2id. Sessions expire after 30 minutes idle or 8 hours absolute;
            five failed attempts lock an account for 15 minutes. Demo credentials are written only to a local,
            git-ignored <code>seed_credentials.txt</code> file during seeding and must be rotated.
          </p>
        </div>
      </section>
      <aside className="login-aside" aria-label="About Anubis">
        <h2>From Nessus reports to decisions</h2>
        <ul>
          <li>Ingest dated Nessus reports from existing data or the Nessus API and consolidate them in one SQL store.</li>
          <li>Enrich every vulnerability with VPR bands, versioned CVSS, vendor patch availability, CISA KEV and the cited Anubis Mortgage Threat Watchlist.</li>
          <li>Measure MTTR only when a later completed scan confirms remediation, excluding active risk-acceptance periods.</li>
          <li>Scope every finding, asset and CSV export to the exact tags on the signed-in account.</li>
        </ul>
      </aside>
    </div>
  )
}
