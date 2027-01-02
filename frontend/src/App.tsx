import { useEffect, useState } from 'react'
import type { FormEvent } from 'react'
import './App.css'
import { ApiError, clearSession, loadSession, login, saveSession, serverIsOnline } from './api'
import type { Session } from './api'

type ServerStatus = 'checking' | 'online' | 'offline'

const STATUS_TEXT: Record<ServerStatus, string> = {
  checking: 'Checking the server',
  online: 'Server online',
  offline: 'Server offline',
}

function BallotBoxMark() {
  return (
    <svg className="mark" viewBox="0 0 32 32" aria-hidden="true">
      <rect x="11" y="3" width="10" height="13" fill="var(--paper)" stroke="currentColor" strokeWidth="1.6" />
      <rect x="4" y="14" width="24" height="15" fill="currentColor" />
      <rect x="10" y="17.5" width="12" height="2" fill="var(--paper)" />
    </svg>
  )
}

interface SignInProps {
  onSignedIn: (session: Session) => void
  onUnreachable: () => void
}

function SignInForm({ onSignedIn, onUnreachable }: SignInProps) {
  const [email, setEmail] = useState('')
  const [password, setPassword] = useState('')
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)

  async function handleSubmit(e: FormEvent) {
    e.preventDefault()
    setBusy(true)
    setError(null)
    try {
      const session = await login(email, password)
      saveSession(session)
      onSignedIn(session)
    } catch (err) {
      if (err instanceof ApiError) {
        setError(err.message)
        if (err.code === 'network') onUnreachable()
      } else {
        setError('Something went wrong. Try again.')
      }
      setBusy(false)
    }
  }

  return (
    <form className="slip" onSubmit={handleSubmit} noValidate>
      <h2 className="slip-title">Member sign-in</h2>

      <div className="field">
        <label htmlFor="email">Email</label>
        <input
          id="email"
          type="email"
          autoComplete="username"
          value={email}
          onChange={(e) => setEmail(e.target.value)}
          required
        />
      </div>

      <div className="field">
        <label htmlFor="password">Password</label>
        <input
          id="password"
          type="password"
          autoComplete="current-password"
          value={password}
          onChange={(e) => setPassword(e.target.value)}
          required
        />
      </div>

      {error && (
        <p className="form-error" role="alert">
          {error}
        </p>
      )}

      <button className="action" type="submit" disabled={busy || !email || !password}>
        {busy ? 'Signing in…' : 'Sign in'}
      </button>

      <p className="slip-note">Accounts are created by the clerk</p>
    </form>
  )
}

function SignedIn({ session, onSignOut }: { session: Session; onSignOut: () => void }) {
  const role = session.member.role === 'clerk' ? 'Clerk' : 'Member'
  return (
    <div className="slip">
      <h2 className="slip-title">You’re signed in</h2>
      <p className="slip-name">{session.member.name}</p>
      <p className="slip-note">{role}. The sitting dashboard will open here.</p>
      <button className="action action-quiet" type="button" onClick={onSignOut}>
        Sign out
      </button>
    </div>
  )
}

function App() {
  const [status, setStatus] = useState<ServerStatus>('checking')
  const [session, setSession] = useState<Session | null>(loadSession)

  useEffect(() => {
    document.title = 'Paillier Voting'
    let cancelled = false
    serverIsOnline().then((ok) => {
      if (!cancelled) setStatus(ok ? 'online' : 'offline')
    })
    return () => {
      cancelled = true
    }
  }, [])

  function signOut() {
    clearSession()
    setSession(null)
  }

  return (
    <div className="page">

      <section className="hero">
        <BallotBoxMark />
        <h1 className="hero-title">Paillier Voting</h1>
        <p className="hero-desc">Secret ballots for a parliament session, built on Paillier encryption</p>
      </section>

      <aside className="bench">
        <div className="bench-inner">
          {session ? (
            <SignedIn session={session} onSignOut={signOut} />
          ) : (
            <SignInForm onSignedIn={setSession} onUnreachable={() => setStatus('offline')} />
          )}
          <p className={`status status-${status}`} role="status">
            <span className="status-dot" aria-hidden="true" />
            {STATUS_TEXT[status]}
          </p>
        </div>
      </aside>
    </div>
  )
}

export default App
