import { useEffect, useState } from 'react'
import type { FormEvent } from 'react'
import './App.css'
import { ApiError, clearSession, loadSession, login, saveSession, serverIsOnline } from './api'
import type { Session } from './api'
import { SAMPLE_CIPHERTEXT, SAMPLE_CIPHERTEXT_DIGITS } from './sampleBallot'

type ServerStatus = 'checking' | 'online' | 'offline'

const STATUS_TEXT: Record<ServerStatus, string> = {
  checking: 'Checking the server',
  online: 'Server online',
  offline: 'Server offline',
}

const STEPS = [
  { title: 'Sealed in your browser', text: 'Encrypted before it is sent' },
  { title: 'Added while sealed', text: 'Multiplied together, never opened' },
  { title: 'Only the total is opened', text: 'One number decrypted, no ballots' },
]

function BallotBoxMark() {
  return (
    <svg className="mark" viewBox="0 0 32 32" aria-hidden="true">
      <rect x="11" y="3" width="10" height="13" fill="var(--paper)" stroke="currentColor" strokeWidth="1.6" />
      <rect x="4" y="14" width="24" height="15" fill="currentColor" />
      <rect x="10" y="17.5" width="12" height="2" fill="var(--paper)" />
    </svg>
  )
}

function PencilCross() {
  return (
    <svg className="cross" viewBox="0 0 24 24" aria-hidden="true">
      <path pathLength="1" d="M5 5.5 C9 9 14 15 19 19.5" />
      <path pathLength="1" d="M19 4.5 C15 9 10 15 5 19" />
    </svg>
  )
}

function Specimen() {
  const options = [
    { label: 'For', marked: true },
    { label: 'Against', marked: false },
    { label: 'Abstain', marked: false },
  ]
  return (
    <section className="specimen" aria-labelledby="specimen-title">
      <h2 id="specimen-title" className="visually-hidden">
        An example ballot, and what the server receives for it
      </h2>

      <figure className="slip-example">
        <div className="slip-example-body">
          <p className="slip-motion">Budget for the year 2027</p>
          <ul className="slip-options">
            {options.map((o) => (
              <li key={o.label} className="slip-option">
                <span className="slip-box">{o.marked && <PencilCross />}</span>
                <span>{o.label}</span>
                {o.marked && <span className="visually-hidden">(marked)</span>}
              </li>
            ))}
          </ul>
        </div>
        <figcaption>What you mark</figcaption>
      </figure>

      <p className="seal-link">Sealed in your browser</p>

      <figure className="cipher">
        <p className="cipher-text">{SAMPLE_CIPHERTEXT}</p>
        <figcaption>
          What the server receives, cut short from {SAMPLE_CIPHERTEXT_DIGITS.toLocaleString('en-US')} digits
        </figcaption>
      </figure>
    </section>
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
      <header className="brand">
        <BallotBoxMark />
        <span className="brand-name">Paillier Voting</span>
      </header>

      <section className="hero">
        <h1 className="hero-title">
          <span className="hero-line">Every vote counted</span>
          <span className="hero-line hero-line-quiet">No vote read</span>
        </h1>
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

      <Specimen />

      <section className="steps" aria-labelledby="steps-title">
        <h2 id="steps-title" className="visually-hidden">
          How a ballot travels
        </h2>
        <ol className="steps-list">
          {STEPS.map((s) => (
            <li key={s.title} className="step">
              <h3 className="step-title">{s.title}</h3>
              <p className="step-text">{s.text}</p>
            </li>
          ))}
        </ol>
      </section>
    </div>
  )
}

export default App