import { useEffect, useState } from 'react'
import './App.css'

type Status = 'checking' | 'online' | 'offline'

const CANDIDATES = ['Python', 'Java', 'Rust']

const STEPS = [
  { title: 'Encrypt', text: 'Your browser locks your vote with the public key. The choice never leaves as plain text.' },
  { title: 'Combine', text: 'The server multiplies all locked ballots together. It adds the votes without opening any.' },
  { title: 'Decrypt', text: 'Only the final total is opened with the private key. No single vote is ever revealed.' },
]

function App() {
  const [status, setStatus] = useState<Status>('checking')
  const [choice, setChoice] = useState<string | null>(null)

  useEffect(() => {
    fetch('/api/health')
      .then((r) => r.json())
      .then((d) => setStatus(d.status === 'ok' ? 'online' : 'offline'))
      .catch(() => setStatus('offline'))
  }, [])

  return (
    <div className="app">
      <header className="header">
        <span className="logo">Paillier Voting</span>
        <span className={`pill pill-${status}`}>
          <span className="dot" />
          {status === 'checking' && 'Checking server...'}
          {status === 'online' && 'Server online'}
          {status === 'offline' && 'Server offline'}
        </span>
      </header>

      <main className="main">
        <section className="hero">
          <h1>Count votes without ever reading them</h1>
          <p>
            A private voting demo built on the Paillier cryptosystem. Votes stay
            encrypted from your browser to the final tally.
          </p>
        </section>

        <section className="steps">
          {STEPS.map((s, i) => (
            <div className="card step" key={s.title}>
              <span className="step-number">{i + 1}</span>
              <h3>{s.title}</h3>
              <p>{s.text}</p>
            </div>
          ))}
        </section>

        <section className="card vote">
          <h2>Best programming language?</h2>
          <p className="muted">Pick one option. (Placeholder: voting is not connected yet.)</p>

          <div className="options">
            {CANDIDATES.map((c) => (
              <button
                key={c}
                className={`option ${choice === c ? 'selected' : ''}`}
                onClick={() => setChoice(c)}
              >
                {c}
              </button>
            ))}
          </div>

          <button className="primary" disabled={!choice}>
            Submit encrypted vote
          </button>
        </section>
      </main>

      <footer className="footer">University cryptography project</footer>
    </div>
  )
}

export default App
